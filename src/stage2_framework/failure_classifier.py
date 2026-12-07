"""Evidence-based failure classification for Stage 2.1 9-stage experiments."""
from __future__ import annotations

from dataclasses import dataclass

FAILURE_CATEGORIES = {
    "package_failure",
    "compatibility_failure",
    "dependency_resolution_failure",
    "build_failure",
    "external_network_build_dependency",
    "infrastructure_error",
    "measurement_tool_error",
    "cache_incomplete",
    "timeout",
    "resource_limit",
    "unknown",
    "artifact_unavailable",
    "import_mapping_unavailable",
}


@dataclass(frozen=True)
class FailureEvidence:
    stage: str
    exit_code: int | None
    stdout: str = ""
    stderr: str = ""
    timed_out: bool = False
    oom_killed: bool = False
    network_denied_events: tuple[str, ...] = ()
    missing_offline_deps: tuple[str, ...] = ()
    infra_signal: str = ""
    measurement_tool_error: bool = False
    measurement_tool_error_reason: str = ""


def classify_failure(ev: FailureEvidence) -> tuple[str, str]:
    """Classify failure strictly from observed evidence (never solely from exit code).

    Priority contract (v0.2.14 P2-B):
    - If resource/timeout/infra limits occurred, those take precedence.
    - If measurement_tool_error=True AND network_denied_events are BOTH present,
      measurement_tool_error MUST NOT be masked: return measurement_tool_error
      while preserving both facts in the rationale.
    - external_network_build_dependency requires structured host-side proxy audit
      events bound to this execution with intact audit integrity.
    """
    diagnostics = (ev.stderr or "").lower()

    if "not_applicable_pending_import_mapping" in diagnostics:
        return "import_mapping_unavailable", "Target distribution import mapping unavailable; import smoke test not evaluated"

    # 1. Explicit timeout / OOM / host infrastructure signals
    if ev.timed_out or "timed out" in diagnostics or "timeoutexpired" in diagnostics:
        return "timeout", f"Stage {ev.stage} exceeded wall-clock timeout"

    if ev.oom_killed or "cannot allocate memory" in diagnostics or "memoryerror" in diagnostics or "killed (oom)" in diagnostics:
        return "resource_limit", f"Stage {ev.stage} hit sandbox memory/resource limit"

    # 2. Trusted host-side measurement/audit integrity error MUST NOT be masked by denials
    if ev.measurement_tool_error:
        reason = ev.measurement_tool_error_reason or (
            f"Stage 2 host-side measurement/audit integrity error during {ev.stage}; outcome is unobserved"
        )
        if ev.network_denied_events:
            return (
                "measurement_tool_error",
                f"{reason}; observed bound Layer B proxy denials were also recorded: "
                + "; ".join(ev.network_denied_events[:5]),
            )
        return "measurement_tool_error", reason

    # 3. Structured Layer B proxy audit denial bound to this execution
    if ev.network_denied_events:
        return (
            "external_network_build_dependency",
            f"Structured Layer B proxy audit denial bound to this execution during {ev.stage}: "
            + "; ".join(ev.network_denied_events[:5]),
        )

    if ev.infra_signal or any(
        tok in diagnostics
        for tok in (
            "no space left on device",
            "sandbox runtime error",
            "container startup failed",
            "microvm boot failed",
            "proxy unreachable",
            "connection refused",
            "connectionreseterror",
            "newconnectionerror",
            "max retries exceeded",
        )
    ):
        return "infrastructure_error", f"Sandbox/host infrastructure error during {ev.stage}"

    # 4. Layer C offline cache completeness
    if ev.missing_offline_deps or (
        "no matching distribution found" in diagnostics and "--no-index" in diagnostics
    ):
        return "cache_incomplete", f"Offline replay cache missing frozen dependency during {ev.stage}"

    # 5. Stage-anchored evidence rules
    if ev.stage == "compatibility_inspection":
        if any(tok in diagnostics for tok in (
            "metadata-generation-failed", "getting requirements to build wheel did not run successfully",
            "python setup.py egg_info did not run successfully", "syntaxerror: leading zeros",
            "syntaxerror: invalid syntax", "failed to build package metadata",
        )):
            return "build_failure", "Package metadata/build hook failed during pip compatibility inspection"
        if any(
            tok in diagnostics
            for tok in (
                "requires-python",
                "requires a different python",
                "not in '<",
                "not in '<=",
                "not a supported wheel on this platform",
                "ignored the following versions that require a different python version",
                "wheel_incompatible",
            )
        ):
            return "compatibility_failure", "Wheel tags or Requires-Python incompatible with target environment"

    if ev.stage == "dependency_resolution":
        if any(
            tok in diagnostics
            for tok in (
                "resolutionimpossible",
                "conflicting dependencies",
                "could not find a version that satisfies",
                "depends on",
            )
        ):
            return "dependency_resolution_failure", "Dependency solver could not satisfy version constraints"

    if ev.stage == "build_and_installation":
        if any(
            tok in diagnostics
            for tok in (
                "failed building wheel",
                "error: command",
                "gcc",
                "clang",
                "cargo",
                "pep 517",
                "get_requires_for_build_wheel",
                "setup.py egg_info",
                "no such file or directory",
                ".h: no such file",
            )
        ):
            return "build_failure", "Source distribution build/compilation failed"
        if any(tok in diagnostics for tok in ("record", "permission denied", "unpack", "hash mismatch")):
            return "package_failure", "Package installation/unpacking failed"

    if ev.stage == "import_smoke_test":
        if any(
            tok in diagnostics
            for tok in (
                "importerror",
                "modulenotfounderror",
                "syntaxerror",
                "undefined symbol",
                "cannot open shared object file",
            )
        ):
            return "package_failure", "Installed package failed post-install import smoke test"

    if ev.stage in {"metadata_verification", "artifact_acquisition", "artifact_integrity_verification", "dependency_acquisition"}:
        if any(tok in diagnostics for tok in ("sha-256 mismatch", "hash mismatch", "404", "not found")):
            return "package_failure", f"Artifact/metadata integrity or availability failure at {ev.stage}"

    return "unknown", f"Unclassified failure evidence at stage {ev.stage} (exit_code={ev.exit_code})"
