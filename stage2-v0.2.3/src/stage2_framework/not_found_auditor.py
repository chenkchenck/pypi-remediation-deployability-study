"""Automated pre-audit and 5-class triage for P2 `not_found` (404) targets.

Only queries PyPI project-level JSON (`https://pypi.org/pypi/<name>/json`) via pure HTTP GET;
never downloads or executes third-party packages.
"""
from __future__ import annotations

import csv
import json
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any, Callable

from .yanked_and_not_found import classify_not_found_root_cause


def _default_http_get_json(url: str, timeout: float) -> tuple[int, dict[str, Any] | None, str]:
    req = urllib.request.Request(
        url,
        headers={"User-Agent": "pypi-remediation-not-found-auditor/0.2.1"},
        method="GET",
    )
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            body = resp.read().decode("utf-8", errors="replace")
            return status, json.loads(body), ""
    except urllib.error.HTTPError as exc:
        return exc.code, None, str(exc)
    except Exception as exc:
        return 0, None, str(exc)


def audit_not_found_targets(
    results_csv: Path,
    output_csv: Path,
    cache_dir: Path | None = None,
    timeout: float = 20.0,
    pause_seconds: float = 0.2,
    fetcher: Callable[[str, float], tuple[int, dict[str, Any] | None, str]] | None = None,
) -> dict[str, Any]:
    with results_csv.open("r", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))

    nf_rows = [r for r in rows if r.get("usability_status", "").strip() == "not_found"]
    get_json = fetcher or _default_http_get_json
    if cache_dir is not None:
        cache_dir.mkdir(parents=True, exist_ok=True)

    project_cache: dict[str, tuple[int, dict[str, Any] | None, str]] = {}
    out_rows: list[dict[str, Any]] = []
    category_counts: dict[str, int] = {}

    for idx, r in enumerate(nf_rows):
        name = r["canonical_name"].strip()
        ver = r["canonical_version"].strip()
        project_url = f"https://pypi.org/pypi/{name}/json"

        if name not in project_cache:
            status, data, err = get_json(project_url, timeout)
            project_cache[name] = (status, data, err)
            if cache_dir is not None and data is not None:
                (cache_dir / f"{name}.project.json").write_text(
                    json.dumps(data, ensure_ascii=False), encoding="utf-8"
                )
            if pause_seconds > 0 and idx + 1 < len(nf_rows):
                time.sleep(pause_seconds)
        else:
            status, data, err = project_cache[name]

        releases = data.get("releases", {}) if isinstance(data, dict) else {}
        release_count = len(releases) if isinstance(releases, dict) else 0
        exact_match_in_releases = ver in releases if isinstance(releases, dict) else False

        if status == 0:
            auto_cat = "QUERY_ERROR"
            evidence_tier = "E3"
        elif status == 404:
            auto_cat = classify_not_found_root_cause(404, ver)
            evidence_tier = "E1"
        elif status == 200:
            # Project exists on PyPI; without external historical evidence, cannot claim NF_DELETED_POST_RELEASE
            auto_cat = classify_not_found_root_cause(200, ver, has_historical_pypi_evidence=False)
            evidence_tier = "E1_PROJECT_EXISTS_VERSION_MISSING"
        else:
            auto_cat = "NF_UNRESOLVED"
            evidence_tier = "E3"

        category_counts[auto_cat] = category_counts.get(auto_cat, 0) + 1
        out_rows.append(
            {
                "target_id": r["target_id"],
                "canonical_name": name,
                "canonical_version": ver,
                "stratum_id": r.get("stratum_id", ""),
                "design_weight": r.get("design_weight", ""),
                "source_class": r.get("source_class", ""),
                "advisory_ids": r.get("advisory_ids", ""),
                "project_url": project_url,
                "project_http_status": status,
                "project_release_count": release_count,
                "exact_match_in_releases": str(exact_match_in_releases).lower(),
                "auto_triage_category": auto_cat,
                "evidence_tier": evidence_tier,
                "manual_review_category": "",
                "historical_evidence_url": "",
                "manual_review_notes": err,
            }
        )

    output_csv.parent.mkdir(parents=True, exist_ok=True)
    if out_rows:
        with output_csv.open("w", encoding="utf-8-sig", newline="") as f:
            w = csv.DictWriter(f, fieldnames=list(out_rows[0].keys()))
            w.writeheader()
            w.writerows(out_rows)

    return {
        "not_found_count": len(out_rows),
        "unique_projects_queried": len(project_cache),
        "auto_triage_counts": category_counts,
        "output_csv": str(output_csv),
    }
