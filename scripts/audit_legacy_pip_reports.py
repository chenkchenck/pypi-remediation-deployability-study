#!/usr/bin/env python3
"""Read-only recovery audit for legacy JSONL produced with `pip --report -`.

The old runner mixed pip's progress output and JSON report on stdout, then tried
json.loads(stdout). This script extracts an embedded pip report without changing
the source JSONL or upgrading any stage outcome. It records whether the report's
direct artifact identity matches the target row.
"""
from __future__ import annotations
import argparse, csv, hashlib, json, re
from pathlib import Path
from urllib.parse import urlsplit

MARKER = "Could not parse pip dependency-resolution report"

def canonicalize(name: str) -> str:
    return re.sub(r"[-_.]+", "-", str(name)).lower()

def extract_report(stdout: str) -> dict | None:
    decoder = json.JSONDecoder()
    for pos, char in enumerate(stdout):
        if char != "{":
            continue
        try:
            obj, _end = decoder.raw_decode(stdout, pos)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and isinstance(obj.get("install"), list) and "version" in obj:
            return obj
    return None

def audit_jsonl(source: Path, output: Path) -> dict:
    raw = source.read_bytes()
    source_hash = hashlib.sha256(raw).hexdigest()
    rows = []
    for line_no, line in enumerate(raw.decode("utf-8").splitlines(), 1):
        if not line.strip():
            continue
        rec = json.loads(line)
        if rec.get("failure_stage") != "dependency_resolution":
            continue
        ev = (rec.get("evidence_manifest") or {}).get("stage_logs", {}).get("dependency_resolution", {})
        stderr = str(ev.get("stderr", ""))
        if MARKER not in stderr:
            continue
        report = extract_report(str(ev.get("stdout", "")))
        matched_target = False
        dependency_count = 0
        if report is not None:
            for item in report.get("install", []):
                dl = item.get("download_info", {}) if isinstance(item, dict) else {}
                meta = item.get("metadata", {}) if isinstance(item, dict) else {}
                url = str(dl.get("url", ""))
                fname = Path(urlsplit(url).path).name
                is_target = (
                    url.startswith("file:///mnt/cache/")
                    and fname == str(rec.get("artifact_filename", ""))
                    and canonicalize(meta.get("name", "")) == canonicalize(rec.get("canonical_name", ""))
                    and str(meta.get("version", "")) == str(rec.get("canonical_version", ""))
                )
                if is_target:
                    matched_target = True
                elif url:
                    dependency_count += 1
        rows.append({
            "target_id": rec.get("target_id", ""),
            "canonical_name": rec.get("canonical_name", ""),
            "canonical_version": rec.get("canonical_version", ""),
            "python_version": rec.get("python_version", ""),
            "legacy_runner_exit_code": ev.get("exit_code", ""),
            "pip_process_exit_code_inferred": "0_by_legacy_runner_control_flow" if report is not None else "unknown",
            "report_status": "recovered_target_identity_verified" if report is not None and matched_target else ("report_found_target_identity_mismatch" if report is not None else "report_not_recovered"),
            "resolved_runtime_dependency_count": dependency_count,
            "source_jsonl_sha256": source_hash,
            "source_line": line_no,
        })
    output.parent.mkdir(parents=True, exist_ok=True)
    fields = list(rows[0]) if rows else ["target_id", "canonical_name", "canonical_version", "python_version", "legacy_runner_exit_code", "pip_process_exit_code_inferred", "report_status", "resolved_runtime_dependency_count", "source_jsonl_sha256", "source_line"]
    with output.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fields); w.writeheader(); w.writerows(rows)
    counts = {}
    for row in rows:
        counts[row["report_status"]] = counts.get(row["report_status"], 0) + 1
    return {"source_jsonl_sha256": source_hash, "rows_audited": len(rows), "report_status_counts": counts, "output_csv": str(output), "note": "Read-only forensic recovery; original JSONL and original pipeline stage outcomes are not modified."}

def main() -> int:
    ap=argparse.ArgumentParser(description=__doc__); ap.add_argument("--results-jsonl",type=Path,required=True); ap.add_argument("--output-csv",type=Path,required=True); a=ap.parse_args()
    print(json.dumps(audit_jsonl(a.results_jsonl,a.output_csv),indent=2)); return 0
if __name__ == "__main__": raise SystemExit(main())
