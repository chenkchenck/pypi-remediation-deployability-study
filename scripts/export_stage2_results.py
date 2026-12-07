#!/usr/bin/env python3
"""Convert Stage 2.1 execution JSONL into the validated analysis CSV schema.

The current runner has a combined build_and_installation stage. Therefore the
CSV `install` column is an end-to-end installation-pipeline outcome, while
`failure_stage` preserves whether failure occurred during build_and_installation
or earlier. It must not be interpreted as a pip-install-only failure rate.
"""
from __future__ import annotations
import argparse, csv, json, hashlib, sys
from pathlib import Path
sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))
from stage2_framework.pipeline import validate_stage_transitions

STAGES = (
    "metadata_verification", "artifact_acquisition", "artifact_integrity_verification",
    "compatibility_inspection", "dependency_resolution", "dependency_acquisition",
    "build_and_installation", "import_smoke_test", "evidence_archival",
)
CSV_FIELDS = [
    "target_id", "canonical_name", "canonical_version", "design_weight",
    "sampling_cell", "size_tier", "python_version", "platform_profile",
    "metadata_status", "target_artifact_fetch", "dependency_resolution",
    "dependency_download", "build", "install", "import_smoke_test", "end_to_end_verified",
    "failure_class", "failure_stage", "failure_rationale", "overall_status",
    "measurement_tool_error", "network_denied_count",
    "artifact_filename", "artifact_sha256", "image_digest", "sandbox_backend",
    "start_time", "end_time", "dynamic_build_dependencies_status",
    "dependency_manifest_sha256", "source_jsonl_sha256", "attempt_count", "attempt_history_sha256",
]

def stage_to_csv(value: str) -> str:
    return {"passed":"success", "failed":"failed", "not_started":"not_started", "not_applicable":"not_applicable"}.get(value, "not_started")

def convert_record(rec: dict, source_hash: str, platform: str, attempt_count: int = 1, attempt_history_sha256: str = "") -> dict:
    ss = rec.get("stage_status") or {}
    missing = set(STAGES) - set(ss)
    if missing:
        raise ValueError(f"record {rec.get('target_id')} missing stage_status keys: {sorted(missing)}")
    validate_stage_transitions(ss)
    overall = rec.get("overall_status")
    if overall not in {"installed_verified", "failed"}:
        raise ValueError(f"unsupported/nonterminal overall_status: {overall!r}")
    if overall == "installed_verified" and any(v != "passed" for v in ss.values()):
        raise ValueError("installed_verified requires all nine stages to be passed")
    if overall == "failed" and "failed" not in ss.values():
        raise ValueError("failed overall_status requires at least one failed stage")
    dep_json = json.dumps(rec.get("dependency_manifest", []), sort_keys=True, separators=(",", ":"))
    ev = rec.get("evidence_manifest") or {}
    tool_err = bool(ev.get("measurement_tool_error")) or rec.get("failure_category") == "measurement_tool_error"
    denied_count = len(ev.get("network_denied_events") or [])
    incomplete = rec.get("failure_category") in {"infrastructure_error", "measurement_tool_error"} or tool_err
    return {
        "target_id": rec["target_id"],
        "canonical_name": rec.get("canonical_name", ""),
        "canonical_version": rec.get("canonical_version", ""),
        "design_weight": rec.get("design_weight", ""),
        "sampling_cell": rec.get("sampling_cell", ""),
        "size_tier": rec.get("size_tier", ""),
        "python_version": rec["python_version"],
        "platform_profile": platform,
        "metadata_status": stage_to_csv(ss["metadata_verification"]),
        "target_artifact_fetch": "success" if all(ss[k] == "passed" for k in ("metadata_verification", "artifact_acquisition", "artifact_integrity_verification")) else ("failed" if any(ss[k] == "failed" for k in ("metadata_verification", "artifact_acquisition", "artifact_integrity_verification")) else "not_started"),
        "dependency_resolution": stage_to_csv(ss["dependency_resolution"]),
        "dependency_download": stage_to_csv(ss["dependency_acquisition"]),
        "build": stage_to_csv(ss["build_and_installation"]),
        "install": (
            "not_started" if incomplete else
            "success" if overall == "installed_verified" or rec.get("failure_stage") in {"import_smoke_test", "evidence_archival"} else
            "failed" if overall == "failed" else
            "success" if ss["build_and_installation"] == "passed" else
            "failed" if ss["build_and_installation"] == "failed" else
            "not_started"
        ),
        "import_smoke_test": ("not_applicable_pending_import_mapping" if rec.get("failure_category") == "import_mapping_unavailable" or "not_applicable_pending_import_mapping" in str(rec.get("failure_rationale", "")) else stage_to_csv(ss["import_smoke_test"])),
        "end_to_end_verified": ("success" if overall == "installed_verified" else
                                 "not_started" if incomplete else "failed"),
        "failure_class": "measurement_tool_error" if tool_err else (rec.get("failure_category") or ""),
        "failure_stage": rec.get("failure_stage") or "",
        "failure_rationale": rec.get("failure_rationale") or "",
        "overall_status": overall,
        "measurement_tool_error": "true" if tool_err else "false",
        "network_denied_count": denied_count,
        "artifact_filename": rec.get("artifact_filename", ""),
        "artifact_sha256": rec.get("artifact_sha256", ""),
        "image_digest": rec.get("image_digest", ""),
        "sandbox_backend": rec.get("sandbox_backend", ""),
        "start_time": rec.get("start_time", ""),
        "end_time": rec.get("end_time", ""),
        "dynamic_build_dependencies_status": ev.get("dynamic_build_dependencies_status", "unknown"),
        "dependency_manifest_sha256": hashlib.sha256(dep_json.encode()).hexdigest(),
        "source_jsonl_sha256": source_hash,
        "attempt_count": attempt_count,
        "attempt_history_sha256": attempt_history_sha256,
    }

def main() -> int:
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--results-jsonl", type=Path, required=True)
    ap.add_argument("--output-csv", type=Path, required=True)
    ap.add_argument("--platform-profile", default="linux-x86_64-glibc-container")
    a=ap.parse_args()
    raw=a.results_jsonl.read_bytes(); source_hash=hashlib.sha256(raw).hexdigest()
    grouped={}
    raw_lines = raw.decode("utf-8").splitlines(keepends=True)
    for line_no, line in enumerate(raw_lines, 1):
        if not line.strip():
            continue
        if line_no == len(raw_lines) and not line.endswith(("\n", "\r")):
            try:
                json.loads(line)
            except json.JSONDecodeError:
                break
        try: rec=json.loads(line)
        except json.JSONDecodeError as exc: raise SystemExit(f"Invalid JSONL line {line_no}: {exc}")
        key=(str(rec.get("target_id", "")),str(rec.get("python_version", "")))
        if not all(key): raise SystemExit(f"Line {line_no}: missing target_id/python_version")
        grouped.setdefault(key,[]).append(rec)
    if not grouped: raise SystemExit("No execution records found")
    records=[]
    for key, attempts in sorted(grouped.items()):
        history=json.dumps(attempts,sort_keys=True,separators=(",",":"),ensure_ascii=False)
        records.append(convert_record(attempts[-1],source_hash,a.platform_profile,len(attempts),hashlib.sha256(history.encode()).hexdigest()))
    a.output_csv.parent.mkdir(parents=True,exist_ok=True)
    with a.output_csv.open("w",encoding="utf-8-sig",newline="") as f:
        w=csv.DictWriter(f,fieldnames=CSV_FIELDS); w.writeheader(); w.writerows(records)
    print(json.dumps({"rows":len(records),"source_jsonl_sha256":source_hash,"output_csv":str(a.output_csv),"note":"install is end-to-end pipeline outcome; build_and_installation is a combined stage; latest attempt selected per cell"},indent=2))
    return 0
if __name__=="__main__": raise SystemExit(main())
