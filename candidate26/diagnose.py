"""Offline diagnostic labels. These observations never change a production outcome."""
import re

SPACE = re.compile(r"\bENOSPC\b|no space left on device", re.I)
PATH = re.compile(r"['\"](/[^'\"]+)['\"]")
HOOK = re.compile(r"getting requirements to build wheel|prepare_metadata_for_build_wheel|"
                  r"metadata-generation-failed|failed to build.*(?:wheel|build dependencies)|get_script_args", re.I)

def diagnose(record, oom_killed=None):
    stage = record.get("failure_stage")
    evidence = record["evidence_manifest"]
    log = evidence["stage_logs"].get(stage, {})
    stderr = log.get("stderr") or ""
    stdout = log.get("stdout") or ""
    text = stderr + "\n" + stdout
    category = record.get("failure_category")
    causes = []
    paths = sorted({p for line in text.splitlines() if SPACE.search(line)
                    for p in PATH.findall(line)})
    if SPACE.search(text):
        causes.append("ENOSPC")
    if category == "timeout":
        causes.append("timeout")
    if stage in {"dependency_resolution", "compatibility_inspection", "build_and_installation"} and HOOK.search(text):
        causes.append("build_hook_failure_evidence")
    if stage == "import_smoke_test" and re.search(r"failed to resolve|temporary failure in name resolution|NameResolutionError", text, re.I):
        causes.append("dns_error_observed")
    if evidence.get("network_denied_events"):
        causes.append("structured_proxy_denial")
    if oom_killed is True:
        causes.append("runtime_confirmed_oom")
    elif log.get("exit_code") in {137, 247, -9}:
        causes.append("termination_without_oom_proof")
    validity = "review" if causes or category in {"unknown", "infrastructure_error", "measurement_tool_error", "resource_limit", "cache_incomplete"} else "unchanged"
    return dict(failure_stage=stage, original_category=category, failure_causes=causes,
                measurement_validity=validity, enospc_paths=paths, exit_code=log.get("exit_code"),
                boundary_breach="not_established_by_denial")
