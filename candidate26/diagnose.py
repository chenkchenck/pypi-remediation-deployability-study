"""Offline diagnostic labels. These observations never change a production outcome."""
import re

SPACE = re.compile(r"\bENOSPC\b|no space left on device", re.I)
PATH = re.compile(r"['\"](/[^'\"]+)['\"]")
HOOK_CONTEXT = re.compile(r"getting requirements to build wheel|prepare_metadata_for_build_wheel|"
                  r"metadata-generation-failed|failed to build.*(?:wheel|build dependencies)|get_script_args", re.I)

# Require a failure statement on one line in one stream. These are observed
# diagnostics, not proof of the package or host responsible for the failure.
HOOK_FAILURE = re.compile(
    r"\b(?:getting requirements to build wheel|preparing metadata \(pyproject\.toml\))"
    r"(?:: finished with status ['\"]error['\"]| did not run successfully\b)"
    r"|\bfailed to build [^\r\n]+ when getting requirements to build wheel\b"
    r"|(?:^|\s)error: metadata-generation-failed\b", re.I)
BACKEND = re.compile(r"^\s*(?:pip\._vendor\.)?pyproject_hooks\._impl\.BackendUnavailable:", re.I)
WHEEL_BUILD = re.compile(r"^\s*(?:ERROR:\s*|×\s*)?failed to build (?:installable )?wheels? for\b",re.I)
BUILD_DEPS = re.compile(r"\bfailed to build .+ when installing build dependencies\b",re.I)
RULE_VERSION = '0.2.26-rc6-hook-v2'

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
    hook = 'not_observed'
    if stage in {"dependency_resolution", "compatibility_inspection", "build_and_installation"}:
        lines = text.splitlines()
        for pattern,label in ((BACKEND,'build_backend_unavailable'),
                              (WHEEL_BUILD,'wheel_build_failure_message'),
                              (BUILD_DEPS,'build_dependency_failure_message')):
            if any(pattern.search(line) for line in lines):
                causes.append(label)
        if any(HOOK_FAILURE.search(line) for line in lines):
            hook = 'explicit_failure_message'
            causes.append("build_hook_failure_evidence")
        elif HOOK_CONTEXT.search(text):
            hook = 'context_only'
    if stage == "import_smoke_test" and re.search(r"failed to resolve|temporary failure in name resolution|NameResolutionError", text, re.I):
        causes.append("dns_error_observed")
    if evidence.get("network_denied_events"):
        causes.append("structured_proxy_denial")
    if oom_killed is True:
        causes.append("runtime_confirmed_oom")
    elif log.get("exit_code") in {137, 247, -9}:
        causes.append("termination_without_oom_proof")
    validity = "review" if causes or category in {"unknown", "infrastructure_error", "measurement_tool_error", "resource_limit", "cache_incomplete"} else "unchanged"
    if hook == 'context_only' and log.get('exit_code') != 0:
        validity = 'review'
    return dict(hook_evidence=hook, rule_version=RULE_VERSION, failure_stage=stage, original_category=category, failure_causes=causes,
                measurement_validity=validity, enospc_paths=paths, exit_code=log.get("exit_code"),
                boundary_breach="not_established_by_denial")
