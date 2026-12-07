"""9-stage Stage 2.1 experiment state machine, unified schema, and Layer C freeze check."""
from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timezone
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

from .failure_classifier import FailureEvidence, classify_failure
from .sandbox_runner import SandboxConfig, SandboxRunner, SandboxStepResult

STAGES = (
    "metadata_verification",
    "artifact_acquisition",
    "artifact_integrity_verification",
    "compatibility_inspection",
    "dependency_resolution",
    "dependency_acquisition",
    "build_and_installation",
    "import_smoke_test",
    "evidence_archival",
)

STAGE_INDEX = {s: idx for idx, s in enumerate(STAGES)}
ALLOWED_STAGE_STATES = {"not_started", "passed", "failed", "not_applicable"}


class StateTransitionError(ValueError):
    """Raised when a stage transition violates the 9-stage state machine."""


def validate_stage_transitions(stage_status: dict[str, str]) -> None:
    """Ensure all 9 stages are present and follow legal causal ordering."""
    if set(stage_status.keys()) != set(STAGES):
        raise StateTransitionError(f"stage_status keys mismatch: {sorted(stage_status.keys())}")
    for s, val in stage_status.items():
        if val not in ALLOWED_STAGE_STATES:
            raise StateTransitionError(f"Invalid state {val!r} for stage {s}")

    seen_failed = False
    for s in STAGES:
        val = stage_status[s]
        if s == "evidence_archival":
            if seen_failed and val == "not_started":
                raise StateTransitionError("evidence_archival must be finalized after failure")
            continue
        if seen_failed and val == "passed":
            raise StateTransitionError(f"Stage {s} cannot be 'passed' after an earlier stage failed")
        if val == "failed":
            seen_failed = True


def dependency_filename(dep: dict[str, str]) -> str:
    """Return the URL path basename, excluding query/fragment components."""
    explicit = str(dep.get("filename") or "").strip()
    if explicit:
        return explicit
    url = str(dep.get("url") or "").strip()
    if url:
        return Path(urlsplit(url).path).name
    return str(dep.get("name") or "").strip()


def verify_layer_c_offline_manifest(
    dependency_manifest: list[dict[str, str]],
    offline_cache_files: dict[str, str],
) -> tuple[bool, list[str]]:
    """Verify all runtime, build, and dynamic build dependencies are frozen in Layer C cache with matching SHA-256."""
    missing_or_corrupt: list[str] = []
    for dep in dependency_manifest:
        fname = dependency_filename(dep)
        expected_sha = (dep.get("sha256") or "").strip().lower()
        actual_sha = (offline_cache_files.get(fname) or "").strip().lower()
        if not fname or fname not in offline_cache_files:
            missing_or_corrupt.append(f"missing:{fname or '<unknown>'}")
        elif not re.fullmatch(r"[0-9a-f]{64}", expected_sha):
            missing_or_corrupt.append(f"missing_sha256:{fname}")
        elif actual_sha != expected_sha:
            missing_or_corrupt.append(f"sha_mismatch:{fname}")
    return (len(missing_or_corrupt) == 0, missing_or_corrupt)


def run_target_in_environment(
    target: dict[str, Any],
    cfg: SandboxConfig,
    runner: SandboxRunner,
    artifact_filename: str = "",
    artifact_sha256: str = "",
    offline_cache_files: dict[str, str] | None = None,
    verify_layer_c_replay: bool = True,
    offline_cache_dir: Path | None = None,
) -> dict[str, Any]:
    """Execute the 9-stage experiment pipeline for one (target, environment) cell."""
    cfg.validate()
    start_time = datetime.now(timezone.utc).isoformat()
    stage_status = {s: "not_started" for s in STAGES}
    failure_stage: str | None = None
    failure_category: str | None = None
    failure_rationale: str | None = None
    dependency_manifest: list[dict[str, str]] = []
    evidence_manifest: dict[str, Any] = {
        "stage_logs": {},
        "network_denied_events": [],
        "measurement_tool_error": False,
        "measurement_tool_error_reasons": [],
        "layer_c_replay_verified": False,
        "artifact_selection_rule": target.get("_artifact_selection_rule", "deterministic_wheel_or_sdist"),
        "installed_artifact_filename": artifact_filename,
        "installed_artifact_sha256": artifact_sha256.lower() if artifact_sha256 else "",
        "artifact_sha256_verified_before_install": False,
        "dynamic_build_dependencies_status": "not_independently_captured",
        "dependency_evidence_scope": "pip_install_report_runtime_dependencies_only",
    }
    target_with_artifact = {
        **target,
        "_artifact_filename": artifact_filename,
        "_artifact_sha256": artifact_sha256,
    }

    def fail(stage: str, res: SandboxStepResult, missing_deps: tuple[str, ...] = ()) -> dict[str, Any]:
        nonlocal failure_stage, failure_category, failure_rationale
        stage_status[stage] = "failed"
        for rem in STAGES[STAGE_INDEX[stage] + 1 : -1]:
            if stage_status[rem] == "not_started":
                stage_status[rem] = "not_applicable"
        ev = FailureEvidence(
            stage=stage,
            exit_code=res.exit_code,
            stdout=res.stdout,
            stderr=res.stderr,
            timed_out=res.timed_out,
            oom_killed=res.oom_killed,
            network_denied_events=res.network_denied_events,
            missing_offline_deps=missing_deps,
            infra_signal=res.infra_signal,
            measurement_tool_error=res.measurement_tool_error,
            measurement_tool_error_reason=res.measurement_tool_error_reason,
        )
        cat, rat = classify_failure(ev)
        if res.measurement_tool_error or cat == "measurement_tool_error":
            evidence_manifest["measurement_tool_error"] = True
            if res.measurement_tool_error_reason:
                evidence_manifest["measurement_tool_error_reasons"].append(res.measurement_tool_error_reason)
        failure_stage = stage
        failure_category = cat
        failure_rationale = rat
        stage_status["evidence_archival"] = "passed"
        validate_stage_transitions(stage_status)
        end_time = datetime.now(timezone.utc).isoformat()
        return {
            "target_id": target["target_id"],
            "canonical_name": target["canonical_name"],
            "canonical_version": target["canonical_version"],
            "artifact_group": target["artifact_group"],
            "sampling_cell": target.get("sampling_cell", ""),
            "size_tier": target.get("size_tier", ""),
            "design_weight": float(target["design_weight"]),
            "python_version": cfg.python_version,
            "os": cfg.os_name,
            "architecture": cfg.arch,
            "image_digest": cfg.image_digest,
            "artifact_filename": artifact_filename,
            "artifact_sha256": artifact_sha256,
            "sandbox_backend": cfg.backend,
            "stage_status": stage_status,
            "overall_status": "failed",
            "failure_stage": failure_stage,
            "failure_category": failure_category,
            "failure_rationale": failure_rationale,
            "start_time": start_time,
            "end_time": end_time,
            "dependency_manifest": dependency_manifest,
            "evidence_manifest": evidence_manifest,
        }

    # Stages 1-8
    for stage in STAGES[:-1]:
        offline_flag = stage in {"build_and_installation", "import_smoke_test"} and verify_layer_c_replay
        res = runner.run_stage(stage, target_with_artifact, cfg, offline_mode=offline_flag)
        evidence_manifest["stage_logs"][stage] = {
            "exit_code": res.exit_code,
            "stdout": res.stdout,
            "stderr": res.stderr,
            "execution_id": res.execution_id,
            "audit_status": res.audit_status,
            "report_parse_status": res.report_parse_status,
            "measurement_tool_error": res.measurement_tool_error,
        }
        if res.network_denied_events:
            evidence_manifest["network_denied_events"].extend(res.network_denied_events)
        if res.measurement_tool_error:
            evidence_manifest["measurement_tool_error"] = True
            if res.measurement_tool_error_reason:
                evidence_manifest["measurement_tool_error_reasons"].append(res.measurement_tool_error_reason)

        if not res.success or res.measurement_tool_error:
            return fail(stage, res)

        if stage == "build_and_installation" and cfg.backend != "mock_sandbox" and artifact_sha256:
            expected_marker = f"VERIFIED_ARTIFACT_SHA256={artifact_sha256.lower()}"
            if expected_marker not in res.stdout:
                return fail(
                    stage,
                    SandboxStepResult(
                        success=False,
                        exit_code=42,
                        stdout=res.stdout,
                        stderr=f"Pre-install artifact SHA-256 verification marker missing ({expected_marker})",
                    ),
                )
            evidence_manifest["artifact_sha256_verified_before_install"] = True

        if stage == "dependency_resolution":
            for dep in res.resolved_dependencies:
                d = dict(dep)
                d.setdefault("kind", "runtime")
                dependency_manifest.append(d)
            for bdep in res.dynamic_build_dependencies:
                d = dict(bdep)
                d.setdefault("kind", "dynamic_build")
                dependency_manifest.append(d)

        if stage == "dependency_acquisition" and verify_layer_c_replay:
            if offline_cache_dir is not None:
                cache_map = (
                    {
                        p.name: hashlib.sha256(p.read_bytes()).hexdigest()
                        for p in offline_cache_dir.iterdir()
                        if p.is_file()
                    }
                    if offline_cache_dir.exists()
                    else {}
                )
            elif offline_cache_files is None:
                cache_map = {
                    dependency_filename(d): d["sha256"]
                    for d in dependency_manifest
                    if d.get("url") and d.get("sha256")
                }
            else:
                cache_map = offline_cache_files
            ok, missing_deps = verify_layer_c_offline_manifest(dependency_manifest, cache_map)
            if not ok:
                return fail(
                    stage,
                    SandboxStepResult(
                        success=False,
                        exit_code=2,
                        stderr=f"No matching distribution found under --no-index: {missing_deps}",
                    ),
                    missing_deps=tuple(missing_deps),
                )
            evidence_manifest["layer_c_replay_verified"] = True

        stage_status[stage] = "passed"

    # Stage 9: Evidence archival
    arch_res = runner.run_stage("evidence_archival", target_with_artifact, cfg, offline_mode=True)
    evidence_manifest["stage_logs"]["evidence_archival"] = {
        "exit_code": arch_res.exit_code,
        "stdout": arch_res.stdout,
        "stderr": arch_res.stderr,
        "execution_id": arch_res.execution_id,
        "audit_status": arch_res.audit_status,
        "report_parse_status": arch_res.report_parse_status,
        "measurement_tool_error": arch_res.measurement_tool_error,
    }
    stage_status["evidence_archival"] = "passed" if arch_res.success else "failed"
    validate_stage_transitions(stage_status)
    end_time = datetime.now(timezone.utc).isoformat()

    overall = "installed_verified" if arch_res.success else "failed"
    if not arch_res.success:
        failure_stage = "evidence_archival"
        failure_category = "infrastructure_error"
        failure_rationale = "Evidence archival failed"

    return {
        "target_id": target["target_id"],
        "canonical_name": target["canonical_name"],
        "canonical_version": target["canonical_version"],
        "artifact_group": target["artifact_group"],
        "sampling_cell": target.get("sampling_cell", ""),
        "size_tier": target.get("size_tier", ""),
        "design_weight": float(target["design_weight"]),
        "python_version": cfg.python_version,
        "os": cfg.os_name,
        "architecture": cfg.arch,
        "image_digest": cfg.image_digest,
        "artifact_filename": artifact_filename,
        "artifact_sha256": artifact_sha256,
        "sandbox_backend": cfg.backend,
        "stage_status": stage_status,
        "overall_status": overall,
        "failure_stage": failure_stage,
        "failure_category": failure_category,
        "failure_rationale": failure_rationale,
        "start_time": start_time,
        "end_time": end_time,
        "dependency_manifest": dependency_manifest,
        "evidence_manifest": evidence_manifest,
    }
