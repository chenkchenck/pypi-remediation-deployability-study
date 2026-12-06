import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from stage2_framework.failure_classifier import FailureEvidence, classify_failure
from stage2_framework.pipeline import (
    STAGES,
    StateTransitionError,
    run_target_in_environment,
    validate_stage_transitions,
    verify_layer_c_offline_manifest,
    dependency_filename,
)
from stage2_framework.sandbox_runner import (
    MockSandboxRunner,
    SandboxConfig,
    SandboxStepResult,
    build_layer_b_container_args,
    build_layer_c_replay_args,
)


class TestPipelineAndRunner(unittest.TestCase):
    def _sample_target(self) -> dict:
        return {
            "target_id": "t001",
            "canonical_name": "synth-pkg",
            "canonical_version": "1.2.3",
            "artifact_group": "wheel_and_sdist",
            "sampling_cell": "wheel_and_sdist|pure=true|req_py=true",
            "size_tier": "small",
            "design_weight": "12.5",
        }

    def _cfg(self, backend: str = "mock_sandbox") -> SandboxConfig:
        return SandboxConfig(
            backend=backend,
            image_digest="sha256:" + "ab" * 32,
            python_version="3.11",
        )

    def test_legal_state_transitions_and_illegal_rejection(self):
        legal = {s: "passed" for s in STAGES}
        validate_stage_transitions(legal)

        illegal = dict(legal)
        illegal["dependency_resolution"] = "failed"
        illegal["build_and_installation"] = "passed"
        with self.assertRaises(StateTransitionError):
            validate_stage_transitions(illegal)

    def test_mock_runner_end_to_end_success_and_layer_c_args(self):
        runner = MockSandboxRunner()
        res = run_target_in_environment(
            target=self._sample_target(),
            cfg=self._cfg(),
            runner=runner,
            artifact_filename="synth_pkg-1.2.3-py3-none-any.whl",
            artifact_sha256="c" * 64,
        )
        self.assertEqual(res["overall_status"], "installed_verified")
        self.assertTrue(res["evidence_manifest"]["layer_c_replay_verified"])
        self.assertEqual(len(runner.calls), 9)

        gvisor_cfg = self._cfg(backend="rootless_gvisor")
        b_args = build_layer_b_container_args(gvisor_cfg, "/tmp/cache")
        c_args = build_layer_c_replay_args(gvisor_cfg, "/tmp/offline")
        self.assertIn("--runtime=runsc", b_args)
        self.assertIn("--network=none", c_args)
        self.assertNotIn("noexec", " ".join(b_args))

    def test_sandbox_config_rejects_noexec_and_docker_sock(self):
        with self.assertRaises(ValueError):
            SandboxConfig(
                backend="rootless_gvisor",
                image_digest="sha256:" + "ab" * 32,
                python_version="3.11",
                tmp_noexec=True,
            ).validate()
        with self.assertRaises(ValueError):
            SandboxConfig(
                backend="rootless_gvisor",
                image_digest="sha256:" + "ab" * 32,
                python_version="3.11",
                mount_docker_sock=True,
            ).validate()

    def test_failure_classification_rules(self):
        self.assertEqual(
            classify_failure(FailureEvidence(stage="build_and_installation", exit_code=1, timed_out=True))[0],
            "timeout",
        )
        self.assertEqual(
            classify_failure(FailureEvidence(stage="build_and_installation", exit_code=137, oom_killed=True))[0],
            "resource_limit",
        )
        self.assertEqual(
            classify_failure(FailureEvidence(stage="build_and_installation", exit_code=1, stderr="gcc: error: foo.h: No such file or directory"))[0],
            "build_failure",
        )
        self.assertEqual(
            classify_failure(FailureEvidence(stage="build_and_installation", exit_code=1, network_denied_events=("https://github.com/x",)))[0],
            "external_network_build_dependency",
        )
        self.assertEqual(
            classify_failure(FailureEvidence(stage="import_smoke_test", exit_code=1, stderr="ModuleNotFoundError: No module named 'x'"))[0],
            "package_failure",
        )

    def test_dependency_filename_strips_query_and_fragment(self):
        dep = {"url": "https://files.pythonhosted.org/packages/pkg.whl?download=1#sha256=" + "a" * 64}
        self.assertEqual(dependency_filename(dep), "pkg.whl")

    def test_layer_c_manifest_fails_closed_without_sha256(self):
        dep = {"name": "dep", "filename": "dep.whl", "url": "https://example/dep.whl"}
        ok, errors = verify_layer_c_offline_manifest([dep], {"dep.whl": "a" * 64})
        self.assertFalse(ok)
        self.assertEqual(errors, ["missing_sha256:dep.whl"])

    def test_layer_c_offline_manifest_detects_missing_dep(self):
        deps = [
            {"name": "dep1", "url": "https://files.pythonhosted.org/dep1-1.0-py3-none-any.whl", "sha256": "a" * 64}
        ]
        ok, errs = verify_layer_c_offline_manifest(deps, {"dep1-1.0-py3-none-any.whl": "a" * 64})
        self.assertTrue(ok)
        self.assertEqual(errs, [])

        ok2, errs2 = verify_layer_c_offline_manifest(deps, {})
        self.assertFalse(ok2)
        self.assertEqual(errs2, ["missing:dep1-1.0-py3-none-any.whl"])

        # Pipeline marks missing offline cache as cache_incomplete, not package_failure
        runner = MockSandboxRunner()
        res = run_target_in_environment(
            target=self._sample_target(),
            cfg=self._cfg(),
            runner=runner,
            offline_cache_files={},
            verify_layer_c_replay=True,
        )
        self.assertEqual(res["overall_status"], "failed")
        self.assertEqual(res["failure_category"], "cache_incomplete")


if __name__ == "__main__":
    unittest.main()
