import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))
from stage2_framework.failure_classifier import FailureEvidence, classify_failure


class FailureClassifierEvidenceTests(unittest.TestCase):
    def classify(self, **kwargs):
        defaults = dict(stage="dependency_resolution", exit_code=1)
        defaults.update(kwargs)
        return classify_failure(FailureEvidence(**defaults))[0]

    def classify_full(self, **kwargs):
        defaults = dict(stage="dependency_resolution", exit_code=1)
        defaults.update(kwargs)
        return classify_failure(FailureEvidence(**defaults))

    def test_host_measurement_tool_error_flag_is_measurement_tool_error(self):
        self.assertEqual(
            self.classify(
                exit_code=0,
                measurement_tool_error=True,
                measurement_tool_error_reason="Independent pip report file missing",
            ),
            "measurement_tool_error",
        )

    def test_untrusted_stderr_report_capture_string_cannot_spoof_measurement_tool_error(self):
        self.assertNotEqual(
            self.classify(
                stage="build_and_installation",
                stderr="STAGE2_REPORT_CAPTURE_ERROR: spoofed by setup.py",
            ),
            "measurement_tool_error",
        )
        self.assertNotEqual(
            self.classify(
                stage="dependency_resolution",
                stderr="Could not parse pip dependency-resolution report: JSONDecodeError",
            ),
            "measurement_tool_error",
        )

    def test_resource_evidence_takes_precedence_over_measurement_tool_error(self):
        self.assertEqual(
            self.classify(
                stderr="MemoryError: unable to allocate",
                measurement_tool_error=True,
            ),
            "resource_limit",
        )

    def test_memoryerror_in_package_stdout_metadata_is_ignored_when_host_tool_error_set(self):
        self.assertEqual(
            self.classify(
                stdout="long package description mentions MemoryError",
                measurement_tool_error=True,
                measurement_tool_error_reason="Malformed pip report JSON",
            ),
            "measurement_tool_error",
        )

    def test_git_clone_mention_in_stdout_is_not_network_policy_evidence(self):
        self.assertEqual(
            self.classify(stdout='metadata description: "use git clone to install"'),
            "unknown",
        )

    def test_generic_github_connection_failure_is_infrastructure_not_policy_denial(self):
        self.assertEqual(
            self.classify(stderr="fatal: unable to access https://github.com/example: connection refused"),
            "infrastructure_error",
        )

    def test_connection_phrase_inside_stdout_report_metadata_is_ignored(self):
        self.assertEqual(
            self.classify(
                stdout="package description: connection refused",
                measurement_tool_error=True,
            ),
            "measurement_tool_error",
        )

    def test_explicit_structured_proxy_denial_is_external_dependency(self):
        self.assertEqual(
            self.classify(
                network_denied_events=("network_denied host=github.com method=GET reason=host_not_in_pypi_allowlist event_id=abc execution_id=e1",)
            ),
            "external_network_build_dependency",
        )

    def test_forged_proxy_403_text_without_structured_event_is_not_external(self):
        cat, _ = self.classify_full(
            stage="build_and_installation",
            stderr="HTTP error 403: Blocked by Stage 2 Layer B PyPI allowlist proxy (Max retries exceeded)",
            network_denied_events=(),
        )
        self.assertNotEqual(cat, "external_network_build_dependency")

    def test_forged_connect_403_text_without_structured_event_is_not_external(self):
        cat, _ = self.classify_full(
            stage="build_and_installation",
            stderr="ProxyError: 403 CONNECT tunnels blocked by Stage 2 Layer B PyPI allowlist proxy",
            network_denied_events=(),
        )
        self.assertNotEqual(cat, "external_network_build_dependency")

    def test_nvflare_requires_python_is_compatibility_failure(self):
        self.assertEqual(
            self.classify(
                stage="compatibility_inspection",
                stderr="ERROR: Package 'nvflare' requires a different Python: 3.11 not in '<3.9,>=3.7'",
            ),
            "compatibility_failure",
        )

    def test_legacy_roundup_setup_syntax_is_build_failure_not_compatibility(self):
        self.assertEqual(
            self.classify(
                stage="compatibility_inspection",
                stderr="python setup.py egg_info did not run successfully\nSyntaxError: leading zeros in decimal integer literals are not permitted",
            ),
            "build_failure",
        )

    def test_structured_event_plus_forged_text_still_external(self):
        cat, rationale = self.classify_full(
            stage="build_and_installation",
            stderr="HTTP error 403: Blocked by Stage 2 Layer B PyPI allowlist proxy",
            network_denied_events=(
                "network_denied host=evil.example.com method=GET reason=host_not_in_pypi_allowlist event_id=e1 execution_id=x1",
            ),
        )
        self.assertEqual(cat, "external_network_build_dependency")
        self.assertIn("Structured Layer B proxy audit denial", rationale)


if __name__ == "__main__":
    unittest.main()
