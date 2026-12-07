#!/usr/bin/env python3
"""Prepare a reproducible Stage-2 environment experiment plan from P2 results.

This script does not download, build, install, or execute any third-party package.
It creates a target-level cohort and a target x environment plan only.
"""
from __future__ import annotations
import argparse, csv, hashlib, json
from pathlib import Path
from datetime import datetime, timezone

PRIMARY_PYTHONS = ["3.11", "3.12", "3.13"]
PRIMARY_PLATFORM = "linux-x86_64-glibc-container"
REQUIRED = {"target_id", "canonical_name", "canonical_version", "design_weight",
            "sampling_group", "stratum_id", "stratum_N_h", "stratum_n_h",
            "usability_status", "files", "wheel_count", "sdist_count",
            "release_requires_python", "has_pure_python_wheel"}


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_int(value: str) -> int:
    try: return int(float(value or 0))
    except (TypeError, ValueError): return 0


def artifact_group(row: dict[str, str]) -> str:
    wheels, sdists = parse_int(row.get("wheel_count", "")), parse_int(row.get("sdist_count", ""))
    if wheels and sdists: return "wheel_and_sdist"
    if wheels: return "wheel_only"
    if sdists: return "sdist_only"
    return "no_classified_artifact"


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--results", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--pythons", default=",".join(PRIMARY_PYTHONS))
    ap.add_argument("--include-yanked-exact-pin", action="store_true",
                    help="Include yanked_release targets in the execution matrix for Exact-Pin only.")
    args = ap.parse_args()
    rows = list(csv.DictReader(args.results.open("r", encoding="utf-8-sig", newline="")))
    if not rows: raise SystemExit("No P2 rows found")
    missing = REQUIRED - set(rows[0])
    if missing: raise SystemExit(f"Missing required columns: {sorted(missing)}")
    ids = [r["target_id"] for r in rows]
    if len(ids) != len(set(ids)): raise SystemExit("Duplicate target_id values")
    if len(rows) != 420: raise SystemExit(f"Expected 420 first-stage rows; got {len(rows)}")
    if sum(r["usability_status"] == "usable" for r in rows) != 383:
        raise SystemExit("Expected 383 metadata-usable targets; inspect source results before proceeding")
    pythons = [x.strip() for x in args.pythons.split(",") if x.strip()]
    if not pythons or len(pythons) != len(set(pythons)): raise SystemExit("Python matrix must be non-empty and unique")
    args.output.mkdir(parents=True, exist_ok=True)
    cohort, plan = [], []
    for r in rows:
        usable = r["usability_status"] == "usable"
        c = dict(r)
        c["stage2_eligible"] = str(usable).lower()
        c["artifact_group"] = artifact_group(r)
        c["has_pure_python_wheel_flag"] = str(r.get("has_pure_python_wheel", "")).lower()
        if usable:
            c["stage2_scope_note"] = "eligible_for_standard_environment_matrix"
        elif args.include_yanked_exact_pin and r["usability_status"] == "yanked_release":
            c["stage2_scope_note"] = "included_in_exact_pin_yanked_sensitivity_matrix; excluded_from_metadata_usable_estimand"
        else:
            c["stage2_scope_note"] = "not_executed_metadata_endpoint_unusable"
        c["stage2_exact_pin_execution"] = str(bool(args.include_yanked_exact_pin and r["usability_status"] == "yanked_release")).lower()
        cohort.append(c)
        execute_target = usable or (args.include_yanked_exact_pin and r["usability_status"] == "yanked_release")
        if execute_target:
            for py in pythons:
                plan.append({
                    "target_id": r["target_id"], "canonical_name": r["canonical_name"],
                    "canonical_version": r["canonical_version"], "design_weight": r["design_weight"],
                    "sampling_group": r["sampling_group"], "stratum_id": r["stratum_id"],
                    "artifact_group": c["artifact_group"], "has_pure_python_wheel": c["has_pure_python_wheel_flag"],
                    "release_requires_python": r.get("release_requires_python", ""),
                    "python_version": py, "platform_profile": PRIMARY_PLATFORM,
                    "metadata_status": r["usability_status"],
                    "execution_regime": "exact_pin_yanked" if r["usability_status"] == "yanked_release" else "standard_usable",
                    "target_artifact_fetch": "not_started", "dependency_resolution": "not_started",
                    "dependency_download": "not_started", "build": "not_started",
                    "install": "not_started", "import_smoke_test": "not_applicable_pending_import_mapping",
                    "failure_class": "", "attempted_utc": "", "environment_digest": "",
                    "runner_version": "stage2-framework-0.2.14", "log_path": ""
                })
    def write_csv(path: Path, data: list[dict[str, str]]) -> None:
        with path.open("w", encoding="utf-8-sig", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(data[0].keys()))
            w.writeheader(); w.writerows(data)
    write_csv(args.output / "stage2_cohort.csv", cohort)
    write_csv(args.output / "stage2_environment_plan.csv", plan)
    manifest = {
        "schema_version": "1.0", "created_utc": datetime.now(timezone.utc).isoformat(),
        "source_results": str(args.results), "source_results_sha256": sha256(args.results),
        "first_stage_rows": len(rows), "first_stage_unique_targets": len(ids),
        "stage2_metadata_usable_targets": sum(r["usability_status"] == "usable" for r in rows),
        "stage2_not_executed_targets": sum(not (r["usability_status"] == "usable" or (args.include_yanked_exact_pin and r["usability_status"] == "yanked_release")) for r in rows),
        "yanked_exact_pin_targets_in_matrix": sum(args.include_yanked_exact_pin and r["usability_status"] == "yanked_release" for r in rows),
        "include_yanked_exact_pin": bool(args.include_yanked_exact_pin),
        "python_matrix": pythons, "platform_profile": PRIMARY_PLATFORM,
        "planned_environment_rows": len(plan),
        "sampling_design": "Retain first-stage target-level stratified SRSWOR weights; 41 text-marker certainty rows remain a separate census component.",
        "estimands": {
            "conditional": "P(environment install success | current PyPI metadata usable), estimated as a domain/ratio estimand with first-stage design weights",
            "end_to_end": "P(environment install success from the full OSV-derived finite frame); metadata-unusable targets are zero for the explicitly PyPI-specific endpoint, and first-stage variance must be recomputed for the composite outcome"
        },
        "safety": "Plan generation only. Do not run untrusted builds/installs on a host with credentials. Use isolated, resource-limited containers and preserve image digests/logs.",
        "non_claims": ["Current PyPI metadata does not establish historical availability.", "A wheel or sdist listing does not establish environment installability.", "This plan does not execute or validate installation."]
    }
    (args.output / "stage2_manifest.json").write_text(json.dumps(manifest, indent=2, ensure_ascii=False)+"\n", encoding="utf-8")
    print(json.dumps({"cohort_rows":len(cohort),"eligible_targets":manifest["stage2_metadata_usable_targets"],
                      "yanked_exact_pin_targets":manifest["yanked_exact_pin_targets_in_matrix"],
                      "excluded_from_execution":manifest["stage2_not_executed_targets"],
                      "environment_rows":len(plan),"manifest":str(args.output/"stage2_manifest.json")}, indent=2))
    return 0

if __name__ == "__main__": raise SystemExit(main())
