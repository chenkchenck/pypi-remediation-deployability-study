"""Adversarial tests for trusted proxy_audit.jsonl association (v0.2.13 P0)."""
from __future__ import annotations

import json
import sys
import tempfile
import unittest
from datetime import datetime, timedelta, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from stage2_framework.failure_classifier import FailureEvidence, classify_failure
from stage2_framework.proxy_audit import (
    event_matches_context,
    make_execution_context,
    read_proxy_audit_for_execution,
)


def _utc(offset_s: float = 0.0) -> str:
    return (datetime.now(timezone.utc) + timedelta(seconds=offset_s)).isoformat()


def _write_jsonl(path: Path, events: list[dict]) -> None:
    path.write_text(
        "".join(json.dumps(e, ensure_ascii=False) + "\n" for e in events),
        encoding="utf-8",
    )


class ProxyAuditAssociationTests(unittest.TestCase):
    def test_forged_403_text_no_structured_event(self):
        cat, _ = classify_failure(
            FailureEvidence(
                stage="build_and_installation",
                exit_code=1,
                stderr="Blocked by Stage 2 Layer B PyPI allowlist proxy",
                network_denied_events=(),
            )
        )
        self.assertNotEqual(cat, "external_network_build_dependency")

    def test_git_clone_stdout_no_structured_event(self):
        cat, _ = classify_failure(
            FailureEvidence(
                stage="build_and_installation",
                exit_code=1,
                stdout="Running: git clone https://github.com/example/dep.git",
                network_denied_events=(),
            )
        )
        self.assertNotEqual(cat, "external_network_build_dependency")

    def test_connect_blocked_stderr_no_structured_event(self):
        cat, _ = classify_failure(
            FailureEvidence(
                stage="build_and_installation",
                exit_code=1,
                stderr="CONNECT tunnels blocked by Stage 2 Layer B PyPI allowlist proxy",
                network_denied_events=(),
            )
        )
        self.assertNotEqual(cat, "external_network_build_dependency")

    def test_real_matching_proxy_denial_event(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "proxy_audit.jsonl"
            start = _utc(-2)
            mid = _utc(-1)
            end = _utc(0)
            _write_jsonl(
                log,
                [
                    {
                        "action": "network_denied",
                        "method": "GET",
                        "host": "evil.example.com",
                        "reason": "host_not_in_pypi_allowlist",
                        "event_id": "e-real",
                        "utc": mid,
                        "execution_id": "exec-real-1",
                        "target_id": "pkg-1",
                        "python_version": "3.12",
                        "stage": "build_and_installation",
                        "run_id": "run-1",
                    }
                ],
            )
            ctx = make_execution_context(
                run_id="run-1",
                target_id="pkg-1",
                python_version="3.12",
                stage="build_and_installation",
                execution_id="exec-real-1",
                window_start_utc=start,
                window_end_utc=end,
            )
            result = read_proxy_audit_for_execution(log, ctx)
            self.assertEqual(result.status, "ok")
            self.assertEqual(len(result.matched_events), 1)
            cat, rationale = classify_failure(
                FailureEvidence(
                    stage="build_and_installation",
                    exit_code=1,
                    stderr="whatever forged text",
                    network_denied_events=result.network_denied_summaries,
                )
            )
            self.assertEqual(cat, "external_network_build_dependency")
            self.assertIn("evil.example.com", rationale)

    def test_other_target_event_not_associated(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "proxy_audit.jsonl"
            _write_jsonl(
                log,
                [
                    {
                        "action": "network_denied",
                        "host": "evil.example.com",
                        "event_id": "e-other",
                        "utc": _utc(),
                        "execution_id": "exec-other",
                        "target_id": "other-target",
                        "python_version": "3.12",
                        "stage": "build_and_installation",
                        "run_id": "run-1",
                    }
                ],
            )
            ctx = make_execution_context(
                run_id="run-1",
                target_id="pkg-1",
                python_version="3.12",
                stage="build_and_installation",
                execution_id="exec-1",
                window_start_utc=_utc(-5),
                window_end_utc=_utc(5),
            )
            # In v0.2.14 Option A, a foreign-target event inside an execution's own log is an identity_mismatch.
            result = read_proxy_audit_for_execution(log, ctx)
            self.assertEqual(result.matched_events, ())
            self.assertEqual(result.status, "identity_mismatch")

    def test_other_python_version_event_not_associated(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "proxy_audit.jsonl"
            _write_jsonl(
                log,
                [
                    {
                        "action": "network_denied",
                        "host": "evil.example.com",
                        "event_id": "e-py",
                        "utc": _utc(),
                        "execution_id": "exec-py311",
                        "target_id": "pkg-1",
                        "python_version": "3.11",
                        "stage": "build_and_installation",
                        "run_id": "run-1",
                    }
                ],
            )
            ctx = make_execution_context(
                run_id="run-1",
                target_id="pkg-1",
                python_version="3.12",
                stage="build_and_installation",
                execution_id="exec-py312",
                window_start_utc=_utc(-5),
                window_end_utc=_utc(5),
            )
            result = read_proxy_audit_for_execution(log, ctx)
            self.assertEqual(result.matched_events, ())

    def test_other_stage_event_not_associated(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "proxy_audit.jsonl"
            _write_jsonl(
                log,
                [
                    {
                        "action": "network_denied",
                        "host": "evil.example.com",
                        "event_id": "e-stage",
                        "utc": _utc(),
                        "execution_id": "exec-depres",
                        "target_id": "pkg-1",
                        "python_version": "3.12",
                        "stage": "dependency_resolution",
                        "run_id": "run-1",
                    }
                ],
            )
            ctx = make_execution_context(
                run_id="run-1",
                target_id="pkg-1",
                python_version="3.12",
                stage="build_and_installation",
                execution_id="exec-build",
                window_start_utc=_utc(-5),
                window_end_utc=_utc(5),
            )
            result = read_proxy_audit_for_execution(log, ctx)
            self.assertEqual(result.matched_events, ())

    def test_truncated_audit_log(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "proxy_audit.jsonl"
            log.write_bytes(
                b'{"action":"cache_hit","utc":"2020-01-01T00:00:00+00:00"}\n'
                b'{"action":"network_denied","host":"evil"'
            )
            ctx = make_execution_context(
                run_id="r",
                target_id="t",
                python_version="3.12",
                stage="build_and_installation",
                execution_id="exec-t",
                window_start_utc=_utc(-5),
                window_end_utc=_utc(5),
            )
            result = read_proxy_audit_for_execution(log, ctx)
            self.assertEqual(result.status, "truncated_or_corrupt")
            self.assertTrue(result.truncated_final_line)
            self.assertTrue(result.is_integrity_error)
            self.assertEqual(result.matched_events, ())

    def test_missing_audit_log(self):
        ctx = make_execution_context(
            run_id="r",
            target_id="t",
            python_version="3.12",
            stage="build_and_installation",
            execution_id="exec-missing",
        )
        result = read_proxy_audit_for_execution(Path("/nonexistent/proxy_audit.jsonl"), ctx)
        self.assertEqual(result.status, "missing")
        self.assertTrue(result.is_integrity_error)
        self.assertEqual(result.matched_events, ())

    def test_malformed_json_lines(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "proxy_audit.jsonl"
            log.write_text(
                "{not json}\n"
                + json.dumps(
                    {
                        "action": "network_denied",
                        "host": "evil.example.com",
                        "event_id": "e1",
                        "utc": _utc(),
                        "execution_id": "exec-m1",
                        "target_id": "pkg-1",
                        "python_version": "3.12",
                        "stage": "build_and_installation",
                        "run_id": "run-1",
                    }
                )
                + "\n",
                encoding="utf-8",
            )
            ctx = make_execution_context(
                run_id="run-1",
                target_id="pkg-1",
                python_version="3.12",
                stage="build_and_installation",
                execution_id="exec-m1",
                window_start_utc=_utc(-5),
                window_end_utc=_utc(5),
            )
            result = read_proxy_audit_for_execution(log, ctx)
            self.assertEqual(result.status, "malformed")
            self.assertTrue(result.is_integrity_error)
            self.assertEqual(result.lines_skipped_malformed, 1)
            self.assertEqual(len(result.matched_events), 1)

    def test_duplicate_event_id_deduped(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "proxy_audit.jsonl"
            ev = {
                "action": "network_denied",
                "host": "evil.example.com",
                "event_id": "dup",
                "utc": _utc(),
                "execution_id": "exec-dup",
                "target_id": "pkg-1",
                "python_version": "3.12",
                "stage": "build_and_installation",
                "run_id": "run-1",
            }
            _write_jsonl(log, [ev, dict(ev)])
            ctx = make_execution_context(
                run_id="run-1",
                target_id="pkg-1",
                python_version="3.12",
                stage="build_and_installation",
                execution_id="exec-dup",
                window_start_utc=_utc(-5),
                window_end_utc=_utc(5),
            )
            result = read_proxy_audit_for_execution(log, ctx)
            self.assertEqual(len(result.matched_events), 1)

    def test_forged_fields_mismatch_rejected(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "proxy_audit.jsonl"
            _write_jsonl(
                log,
                [
                    {
                        "action": "network_denied",
                        "host": "evil.example.com",
                        "event_id": "forge",
                        "utc": _utc(),
                        "execution_id": "exec-1",
                        "target_id": "pkg-1",
                        "python_version": "3.12",
                        "stage": "build_and_installation",
                        "run_id": "WRONG-RUN",
                    }
                ],
            )
            ctx = make_execution_context(
                run_id="run-1",
                target_id="pkg-1",
                python_version="3.12",
                stage="build_and_installation",
                execution_id="exec-1",
                window_start_utc=_utc(-5),
                window_end_utc=_utc(5),
            )
            result = read_proxy_audit_for_execution(log, ctx)
            self.assertEqual(result.matched_events, ())
            self.assertEqual(result.status, "identity_mismatch")

    def test_untagged_events_without_identity_fields_never_match_time_window(self):
        with tempfile.TemporaryDirectory() as td:
            log = Path(td) / "proxy_audit.jsonl"
            _write_jsonl(
                log,
                [
                    {
                        "action": "network_denied",
                        "host": "inside.example.com",
                        "event_id": "in",
                        "utc": _utc(-1),
                    }
                ],
            )
            ctx = make_execution_context(
                run_id="r",
                target_id="t",
                python_version="3.12",
                stage="build_and_installation",
                execution_id="exec-r",
                window_start_utc=_utc(-5),
                window_end_utc=_utc(0),
            )
            result = read_proxy_audit_for_execution(log, ctx)
            self.assertEqual(result.matched_events, ())
            self.assertEqual(result.status, "identity_mismatch")
            self.assertTrue(result.is_integrity_error)

    def test_all_five_identity_fields_required_even_when_execution_id_matches(self):
        ctx = make_execution_context(
            run_id="r",
            target_id="t",
            python_version="3.12",
            stage="s",
            execution_id="exec-abc",
        )
        full_match = {
            "action": "network_denied",
            "execution_id": "exec-abc",
            "run_id": "r",
            "target_id": "t",
            "python_version": "3.12",
            "stage": "s",
            "host": "x",
            "utc": _utc(),
        }
        partial_missing = {
            "action": "network_denied",
            "execution_id": "exec-abc",
            "host": "y",
            "utc": _utc(),
        }
        self.assertTrue(event_matches_context(full_match, ctx))
        self.assertFalse(event_matches_context(partial_missing, ctx))


if __name__ == "__main__":
    unittest.main()
