#!/usr/bin/env python3
"""Design-based Stage-2 estimates for conditional, end-to-end, and paired cross-environment reachability."""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from stage2_framework.statistics import (
    estimate_paired_difference,
    estimate_single_environment,
)


def read_csv(p: Path) -> list[dict[str, str]]:
    with p.open(encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def estimate(rows, y_by_id, d_by_id):
    return estimate_single_environment(rows, y_by_id, d_by_id)


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cohort", type=Path, required=True)
    ap.add_argument("--results", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()

    cohort = read_csv(args.cohort)
    results = read_csv(args.results)
    if not cohort or not results:
        raise SystemExit("Cohort/results must not be empty")
    if len({r["target_id"] for r in cohort}) != len(cohort):
        raise SystemExit("Duplicate cohort target IDs")
    keys = [(r["target_id"], r["python_version"], r["platform_profile"]) for r in results]
    if len(keys) != len(set(keys)):
        raise SystemExit("Duplicate result environment keys")

    envs = sorted({(r["python_version"], r["platform_profile"]) for r in results})
    reports = {}
    y_by_env: dict[tuple[str, str], dict[str, float]] = {}
    u_by_id: dict[str, float] = {
        c["target_id"]: (1.0 if c["usability_status"] == "usable" else 0.0) for c in cohort
    }

    for py, platform in envs:
        env_rows = [r for r in results if r["python_version"] == py and r["platform_profile"] == platform]
        by_id = {r["target_id"]: r for r in env_rows}
        eligible = [r for r in cohort if r["usability_status"] == "usable"]
        missing = {r["target_id"] for r in eligible} - set(by_id)
        if missing:
            raise SystemExit(f"Incomplete {py}/{platform}: {len(missing)} eligible targets have no result row")
        y: dict[str, float] = {}
        for c in cohort:
            tid = c["target_id"]
            if u_by_id[tid] == 0.0:
                y[tid] = 0.0
                continue
            r = by_id[tid]
            if r.get("install") not in {"success", "failed"}:
                raise SystemExit(f"Incomplete install outcome for {tid} {py}: {r.get('install')!r}")
            y[tid] = 1.0 if r["install"] == "success" else 0.0
        y_by_env[(py, platform)] = y
        reports[f"python_{py}_{platform}"] = estimate(cohort, y, u_by_id)

    paired_diffs = {}
    for i in range(len(envs)):
        for j in range(i + 1, len(envs)):
            env_a, env_b = envs[i], envs[j]
            if env_a[1] != env_b[1]:
                continue
            key = f"python_{env_b[0]}_minus_{env_a[0]}_{env_a[1]}"
            paired_diffs[key] = estimate_paired_difference(cohort, y_by_env[env_a], y_by_env[env_b], u_by_id)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": "2.0",
        "analysis": "stage2_design_based_reachability",
        "environment_estimates": reports,
        "paired_environment_differences": paired_diffs,
        "interpretation_limits": [
            "Conditional estimate is a domain ratio using first-stage design weights.",
            "End-to-end endpoint codes current-PyPI-metadata-unusable targets as zero by definition.",
            "Intervals use Satterthwaite degrees of freedom and Student's t distribution; zero-variance cases are explicitly marked degenerated.",
            "This does not estimate historical availability or downstream-constrained remediation.",
        ],
    }
    args.output.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(
        json.dumps(
            {
                k: {
                    "end_to_end": v["end_to_end"]["estimate"],
                    "conditional": v["conditional_on_metadata_usable"]["estimate"],
                }
                for k, v in reports.items()
            },
            indent=2,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
