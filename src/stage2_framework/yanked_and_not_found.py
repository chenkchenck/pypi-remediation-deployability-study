"""Yanked (Strict vs Exact-Pin) and not_found (5-class) classification helpers."""
from __future__ import annotations

import json
from packaging.version import InvalidVersion, Version
from typing import Any

NOT_FOUND_CATEGORIES = {
    "NF_NON_PYPI_OR_MAPPING_ERR",
    "NF_VERSION_UNPUBLISHED",
    "NF_PRERELEASE_OMITTED",
    "NF_DELETED_POST_RELEASE",
    "NF_UNRESOLVED",
}


def inspect_yanked_status(release_yanked: bool, files_json: str) -> dict[str, Any]:
    """Distinguish version-level yanked from file-level yanked without conflating empty files with all-yanked."""
    files = json.loads(files_json) if (files_json or "").strip() else []
    if not isinstance(files, list):
        files = []
    total = len(files)
    yanked_files = sum(1 for f in files if isinstance(f, dict) and bool(f.get("yanked", False)))
    non_yanked_files = total - yanked_files
    # Empty file list CANNOT imply all_files_yanked!
    all_files_yanked = total > 0 and yanked_files == total
    partial_files_yanked = total > 0 and 0 < yanked_files < total
    return {
        "release_yanked": bool(release_yanked),
        "total_files": total,
        "yanked_files": yanked_files,
        "non_yanked_files": non_yanked_files,
        "all_files_yanked": all_files_yanked,
        "partial_files_yanked": partial_files_yanked,
        "strict_usable": (not release_yanked) and (non_yanked_files > 0),
        "exact_pin_candidate": bool(release_yanked) and (total > 0),
    }


def yanked_outcome_by_policy(
    usability_status: str,
    policy: str,
    exact_pin_installed: bool | None = None,
) -> float:
    """Return 0/1 outcome for Strict vs Exact-Pin policy.

    Under Exact-Pin, yanked_release outcome MUST come from measured sandbox installation (never hardcoded).
    """
    if policy not in {"strict", "exact_pin"}:
        raise ValueError(f"Unknown yanked policy: {policy!r}")
    if usability_status == "usable":
        return 1.0
    if usability_status == "yanked_release":
        if policy == "strict":
            return 0.0
        if exact_pin_installed is None:
            raise ValueError("exact_pin policy requires measured exact_pin_installed result for yanked_release")
        return 1.0 if exact_pin_installed else 0.0
    return 0.0


def classify_not_found_root_cause(
    project_http_status: int,
    canonical_version: str,
    has_historical_pypi_evidence: bool = False,
    has_non_pypi_or_mapping_evidence: bool = False,
) -> str:
    """Classify a 404 not_found target into one of 5 mutually exclusive categories.

    Never claims NF_DELETED_POST_RELEASE without explicit historical PyPI evidence.
    """
    if project_http_status == 404 or has_non_pypi_or_mapping_evidence:
        return "NF_NON_PYPI_OR_MAPPING_ERR"
    if project_http_status == 200:
        if has_historical_pypi_evidence:
            return "NF_DELETED_POST_RELEASE"
        try:
            if Version(canonical_version).is_prerelease:
                return "NF_PRERELEASE_OMITTED"
        except InvalidVersion:
            return "NF_UNRESOLVED"
        # A current project-level 200 plus absent release does not prove it was
        # never published; without historical evidence keep the result unresolved.
        return "NF_UNRESOLVED"
    return "NF_UNRESOLVED"
