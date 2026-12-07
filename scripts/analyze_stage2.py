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


def complete_case_summary(rows, y_by_id, u_by_id):
    """Weighted descriptive ratios for observed cells; no design CI is claimed."""
    observed_weight = sum(float(r["design_weight"]) for r in rows)
    success_weight = sum(float(r["design_weight"]) * float(y_by_id[r["target_id"]]) for r in rows)
    usable_weight = sum(float(r["design_weight"]) * float(u_by_id[r["target_id"]]) for r in rows)
    usable_success_weight = sum(float(r["design_weight"]) * float(u_by_id[r["target_id"]]) * float(y_by_id[r["target_id"]]) for r in rows)
    return {
        "estimand": "complete_case_weighted_descriptive_ratio",
        "observed_weight": observed_weight,
        "end_to_end": {"estimate": success_weight / observed_weight if observed_weight else None, "success_weight": success_weight},
        "conditional_on_metadata_usable": {"estimate": usable_success_weight / usable_weight if usable_weight else None, "usable_weight": usable_weight},
        "design_based_confidence_interval": None,
        "variance_note": "No design-based CI is claimed because infrastructure nonresponse changes within-stratum observed sample sizes; use the full-cohort sensitivity bounds for identification uncertainty.",
    }


def paired_complete_case_summary(rows, ya, yb, u):
    weight = sum(float(r["design_weight"]) for r in rows)
    delta = sum(float(r["design_weight"]) * (float(yb[r["target_id"]]) - float(ya[r["target_id"]])) for r in rows)
    uw = sum(float(r["design_weight"]) * float(u[r["target_id"]]) for r in rows)
    udelta = sum(float(r["design_weight"]) * float(u[r["target_id"]]) * (float(yb[r["target_id"]]) - float(ya[r["target_id"]])) for r in rows)
    return {"estimand": "complete_case_weighted_paired_descriptive_difference", "end_to_end_difference": delta / weight if weight else None, "conditional_difference": udelta / uw if uw else None, "observed_weight": weight, "usable_weight": uw, "design_based_confidence_interval": None}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--cohort", type=Path, required=True)
    ap.add_argument("--results", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    ap.add_argument("--infra-policy", choices=("fail", "exclude_with_bounds"), default="fail",
                    help="Fail on infrastructure-not-started outcomes, or report worst/best-case bounds.")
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
    sensitivity_bounds = {}
    y_by_env: dict[tuple[str, str], dict[str, float]] = {}
    observed_rows_by_env: dict[tuple[str, str], list[dict[str, str]]] = {}
    infra_ids_by_env: dict[tuple[str, str], set[str]] = {}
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
        infra_ids: set[str] = set()
        for c in cohort:
            tid = c["target_id"]
            if u_by_id[tid] == 0.0:
                y[tid] = 0.0
                continue
            r = by_id[tid]
            if r.get("install") == "not_started" and r.get("failure_class") in {"infrastructure_error", "measurement_tool_error"}:
                infra_ids.add(tid)
                if args.infra_policy == "fail":
                    raise SystemExit(f"Unobserved infrastructure/tooling outcome for {tid} {py}; rerun or use --infra-policy exclude_with_bounds")
                y[tid] = 0.0  # conservative lower bound; upper bound recomputed below
            elif r.get("install") in {"success", "failed"}:
                y[tid] = 1.0 if r["install"] == "success" else 0.0
            else:
                raise SystemExit(f"Invalid install outcome for {tid} {py}: {r.get('install')!r}")
        y_by_env[(py, platform)] = y
        infra_ids_by_env[(py, platform)] = infra_ids
        observed_ids = (set(by_id) - infra_ids) | {tid for tid, usable in u_by_id.items() if usable == 0.0}
        observed_rows = [c for c in cohort if c["target_id"] in observed_ids]
        observed_rows_by_env[(py, platform)] = observed_rows
        observed_u = {c["target_id"]: u_by_id[c["target_id"]] for c in observed_rows}
        observed_y = {c["target_id"]: y[c["target_id"]] for c in observed_rows}
        if infra_ids:
            # Primary estimate is explicitly complete-case: infrastructure-
            # incomplete cells are removed from both numerator and denominator.
            reports[f"python_{py}_{platform}"] = complete_case_summary(observed_rows, observed_y, observed_u)
            y_lo = dict(y)
            y_hi = dict(y)
            for tid in infra_ids:
                y_lo[tid] = 0.0
                y_hi[tid] = 1.0
            low = estimate(cohort, y_lo, u_by_id)
            high = estimate(cohort, y_hi, u_by_id)
            sensitivity_bounds[f"python_{py}_{platform}"] = {
                "infrastructure_incomplete_n": len(infra_ids),
                "complete_case_estimate": reports[f"python_{py}_{platform}"],
                "full_cohort_lower_bound_all_incomplete_fail": low,
                "full_cohort_upper_bound_all_incomplete_success": high,
                "bound_interpretation": "Full-cohort identification bounds; incomplete infrastructure outcomes set to 0 or 1. Complete-case estimate excludes them from numerator and denominator.",
            }
        else:
            reports[f"python_{py}_{platform}"] = estimate(cohort, y, u_by_id)

    paired_diffs = {}
    for i in range(len(envs)):
        for j in range(i + 1, len(envs)):
            env_a, env_b = envs[i], envs[j]
            if env_a[1] != env_b[1]:
                continue
            key = f"python_{env_b[0]}_minus_{env_a[0]}_{env_a[1]}"
            missing_pair = infra_ids_by_env[env_a] | infra_ids_by_env[env_b]
            paired_rows = [c for c in cohort if c["target_id"] not in missing_pair]
            if missing_pair:
                paired_complete = paired_complete_case_summary(paired_rows, y_by_env[env_a], y_by_env[env_b], u_by_id)
                d_lo_a = dict(y_by_env[env_a]); d_lo_b = dict(y_by_env[env_b])
                d_hi_a = dict(y_by_env[env_a]); d_hi_b = dict(y_by_env[env_b])
                for tid in missing_pair:
                    # Preserve any observed counterpart; vary only the outcome
                    # that is actually infrastructure-incomplete.
                    if tid in infra_ids_by_env[env_a]:
                        d_lo_a[tid], d_hi_a[tid] = 1.0, 0.0
                    if tid in infra_ids_by_env[env_b]:
                        d_lo_b[tid], d_hi_b[tid] = 0.0, 1.0
                paired_diffs[key] = {
                    "complete_case": paired_complete,
                    "full_cohort_lower_bound": estimate_paired_difference(cohort, d_lo_a, d_lo_b, u_by_id),
                    "full_cohort_upper_bound": estimate_paired_difference(cohort, d_hi_a, d_hi_b, u_by_id),
                    "infrastructure_incomplete_pair_n": len(missing_pair),
                }
            else:
                paired_diffs[key] = estimate_paired_difference(cohort, y_by_env[env_a], y_by_env[env_b], u_by_id)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": "2.0",
        "analysis": "stage2_design_based_reachability",
        "environment_estimates": reports,
        "paired_environment_differences": paired_diffs,
        "infrastructure_sensitivity_bounds": sensitivity_bounds,
        "infra_policy": args.infra_policy,
        "interpretation_limits": [
            "Under exclude_with_bounds, primary environment estimates are complete-case estimates excluding infrastructure-incomplete cells from numerator and denominator; full-cohort lower/upper bounds are reported separately.",
            "Paired contrasts with infrastructure-incomplete cells report complete-case contrasts and conservative full-cohort bounds.",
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
