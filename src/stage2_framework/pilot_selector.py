"""Deterministic 12-target Stage 2.1 engineering pilot selector."""
from __future__ import annotations

import csv
import hashlib
import json
import math
from collections import Counter, defaultdict
from dataclasses import dataclass
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from . import __version__

DEFAULT_SEED = 20261205
EXPECTED_CANDIDATE_COUNT = 344
SIZE_TIER_PRIORITY = ("small", "medium", "large")

# Fixed target quotas across (artifact_group, has_pure_python_wheel, has_requires_python)
TARGET_QUOTAS: dict[tuple[str, str, str], int] = {
    ("sdist_only", "false", "false"): 2,
    ("sdist_only", "false", "true"): 2,
    ("wheel_and_sdist", "false", "false"): 1,
    ("wheel_and_sdist", "false", "true"): 1,
    ("wheel_and_sdist", "true", "false"): 1,
    ("wheel_and_sdist", "true", "true"): 1,
    ("wheel_only", "false", "false"): 1,
    ("wheel_only", "false", "true"): 1,
    ("wheel_only", "true", "false"): 1,
    ("wheel_only", "true", "true"): 1,
}


class PilotSelectionError(ValueError):
    """Raised when input data violates pilot selection invariants."""


@dataclass(frozen=True)
class CandidateRecord:
    target_id: str
    canonical_name: str
    canonical_version: str
    artifact_group: str
    has_pure_python_wheel: str
    has_requires_python: str
    rep_size_bytes: int
    size_tier: str
    stable_hash: str
    design_weight: str
    stratum_id: str
    sampling_group: str
    raw_row: dict[str, str]

    @property
    def cell_key(self) -> tuple[str, str, str]:
        return (self.artifact_group, self.has_pure_python_wheel, self.has_requires_python)

    @property
    def cell_label(self) -> str:
        return f"{self.artifact_group}|pure={self.has_pure_python_wheel}|req_py={self.has_requires_python}"

    @property
    def sort_tuple(self) -> tuple[str, str, str]:
        return (self.stable_hash, self.canonical_name, self.canonical_version)


def file_sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def stable_sort_key(seed: int, canonical_name: str, canonical_version: str) -> str:
    payload = f"{seed}|{canonical_name}|{canonical_version}".encode("utf-8")
    return hashlib.sha256(payload).hexdigest()


def parse_int(value: Any) -> int:
    try:
        return int(float(value or 0))
    except (TypeError, ValueError):
        return 0


def classify_artifact_group(row: dict[str, str]) -> str:
    wheels = parse_int(row.get("wheel_count", ""))
    sdists = parse_int(row.get("sdist_count", ""))
    if wheels > 0 and sdists > 0:
        return "wheel_and_sdist"
    if wheels > 0:
        return "wheel_only"
    if sdists > 0:
        return "sdist_only"
    return "no_classified_artifact"


def normalize_bool_str(value: str) -> str:
    v = str(value or "").strip().lower()
    if v in {"true", "1", "yes"}:
        return "true"
    if v in {"false", "0", "no", ""}:
        return "false"
    raise PilotSelectionError(f"Invalid boolean field value: {value!r}")


def extract_rep_size_bytes(row: dict[str, str]) -> int:
    """Return min(size) among non-yanked files; raise PilotSelectionError on anomalies."""
    raw_files = (row.get("files") or "").strip()
    if not raw_files:
        raise PilotSelectionError(
            f"Missing files JSON for {row.get('canonical_name')}=={row.get('canonical_version')}"
        )
    try:
        files = json.loads(raw_files)
    except json.JSONDecodeError as exc:
        raise PilotSelectionError(
            f"Invalid files JSON for {row.get('canonical_name')}=={row.get('canonical_version')}: {exc}"
        ) from exc
    if not isinstance(files, list) or not files:
        raise PilotSelectionError(
            f"Empty files list for {row.get('canonical_name')}=={row.get('canonical_version')}"
        )
    non_yanked = [f for f in files if isinstance(f, dict) and not bool(f.get("yanked", False))]
    if not non_yanked:
        raise PilotSelectionError(
            f"All files are yanked for usable target {row.get('canonical_name')}=={row.get('canonical_version')}"
        )
    sizes: list[int] = []
    for f in non_yanked:
        sz = f.get("size")
        if sz is None or isinstance(sz, bool) or not isinstance(sz, (int, float)) or int(sz) <= 0:
            raise PilotSelectionError(
                f"Missing or non-positive file size in {row.get('canonical_name')}=={row.get('canonical_version')}: {sz!r}"
            )
        sizes.append(int(sz))
    return min(sizes)


def select_pilot_targets(
    results_csv: Path,
    seed: int = DEFAULT_SEED,
    expected_candidates: int | None = EXPECTED_CANDIDATE_COUNT,
    allow_candidate_count_mismatch: bool = False,
) -> dict[str, Any]:
    with results_csv.open("r", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))
    if not rows:
        raise PilotSelectionError("Input P2 results CSV is empty")

    required_cols = {
        "target_id",
        "canonical_name",
        "canonical_version",
        "usability_status",
        "has_malware_text_marker",
        "wheel_count",
        "sdist_count",
        "has_pure_python_wheel",
        "release_requires_python",
        "files",
        "design_weight",
        "stratum_id",
        "sampling_group",
    }
    missing = required_cols - set(rows[0].keys())
    if missing:
        raise PilotSelectionError(f"Missing required columns: {sorted(missing)}")

    # Validate uniqueness in input
    seen_ids: set[str] = set()
    seen_pairs: set[tuple[str, str]] = set()
    for r in rows:
        tid = r["target_id"].strip()
        pair = (r["canonical_name"].strip(), r["canonical_version"].strip())
        if tid in seen_ids:
            raise PilotSelectionError(f"Duplicate target_id in input: {tid}")
        if pair in seen_pairs:
            raise PilotSelectionError(f"Duplicate (canonical_name, canonical_version) in input: {pair}")
        seen_ids.add(tid)
        seen_pairs.add(pair)

    # Filter candidate pool
    pool_raw: list[dict[str, str]] = []
    for r in rows:
        if r["usability_status"].strip() == "usable" and normalize_bool_str(r["has_malware_text_marker"]) == "false":
            pool_raw.append(r)

    candidate_count = len(pool_raw)
    count_discrepancy_report: dict[str, Any] | None = None
    if expected_candidates is not None and candidate_count != expected_candidates:
        count_discrepancy_report = {
            "expected_candidate_count": expected_candidates,
            "actual_candidate_count": candidate_count,
            "total_input_rows": len(rows),
            "usable_rows": sum(1 for r in rows if r["usability_status"].strip() == "usable"),
            "marker_usable_rows": sum(
                1
                for r in rows
                if r["usability_status"].strip() == "usable"
                and normalize_bool_str(r["has_malware_text_marker"]) == "true"
            ),
        }
        if not allow_candidate_count_mismatch:
            raise PilotSelectionError(
                f"Candidate pool count mismatch: expected {expected_candidates}, got {candidate_count}. "
                f"Details: {json.dumps(count_discrepancy_report)}"
            )

    if candidate_count < 12:
        raise PilotSelectionError(f"Insufficient candidates ({candidate_count}) to select 12 unique targets")

    # Compute rep_size_bytes and sort for deterministic size_tier
    enriched: list[tuple[int, str, str, dict[str, str]]] = []
    for r in pool_raw:
        rep_size = extract_rep_size_bytes(r)
        enriched.append((rep_size, r["canonical_name"].strip(), r["canonical_version"].strip(), r))
    enriched.sort(key=lambda x: (x[0], x[1], x[2]))

    n_pool = len(enriched)
    t1 = math.floor(n_pool / 3)
    t2 = math.floor((2 * n_pool) / 3)

    candidates: list[CandidateRecord] = []
    for idx, (rep_size, name, ver, r) in enumerate(enriched):
        if idx < t1:
            tier = "small"
        elif idx < t2:
            tier = "medium"
        else:
            tier = "large"
        ag = classify_artifact_group(r)
        if ag == "no_classified_artifact":
            raise PilotSelectionError(f"Usable target has no classified artifact: {name}=={ver}")
        pure = normalize_bool_str(r["has_pure_python_wheel"])
        req_py = "true" if (r.get("release_requires_python") or "").strip() else "false"
        sh = stable_sort_key(seed, name, ver)
        candidates.append(
            CandidateRecord(
                target_id=r["target_id"].strip(),
                canonical_name=name,
                canonical_version=ver,
                artifact_group=ag,
                has_pure_python_wheel=pure,
                has_requires_python=req_py,
                rep_size_bytes=rep_size,
                size_tier=tier,
                stable_hash=sh,
                design_weight=r["design_weight"].strip(),
                stratum_id=r["stratum_id"].strip(),
                sampling_group=r["sampling_group"].strip(),
                raw_row=r,
            )
        )

    # Group candidates by cell
    by_cell: dict[tuple[str, str, str], list[CandidateRecord]] = defaultdict(list)
    for c in candidates:
        by_cell[c.cell_key].append(c)
    for cell_list in by_cell.values():
        cell_list.sort(key=lambda c: c.sort_tuple)

    all_cells = sorted(set(TARGET_QUOTAS.keys()) | set(by_cell.keys()))
    capacities = {cell: len(by_cell.get(cell, [])) for cell in all_cells}
    remaining_cap = dict(capacities)
    final_quotas: dict[tuple[str, str, str], int] = {cell: 0 for cell in all_cells}
    shortfall_transfers: list[dict[str, Any]] = []

    # Step 1: Assign initial quotas capped at cell capacity, accumulating deficits
    deficits: list[tuple[tuple[str, str, str], int]] = []
    for cell in sorted(TARGET_QUOTAS.keys()):
        want = TARGET_QUOTAS[cell]
        cap = remaining_cap[cell]
        take = min(want, cap)
        final_quotas[cell] += take
        remaining_cap[cell] -= take
        if take < want:
            deficits.append((cell, want - take))

    # Step 2: Deterministic shortfall fallback (same artifact_group first, then cross-group)
    for src_cell, deficit in deficits:
        src_group = src_cell[0]
        rem_def = deficit
        while rem_def > 0:
            same_group = [
                c for c in all_cells if c[0] == src_group and remaining_cap[c] > 0
            ]
            if same_group:
                same_group.sort(key=lambda c: (-remaining_cap[c], c))
                dst_cell = same_group[0]
                scope = "same_artifact_group"
            else:
                cross_group = [c for c in all_cells if remaining_cap[c] > 0]
                if not cross_group:
                    raise PilotSelectionError(
                        f"Candidate pool exhausted while resolving deficit for {src_cell}"
                    )
                cross_group.sort(key=lambda c: (-remaining_cap[c], c))
                dst_cell = cross_group[0]
                scope = "cross_artifact_group"
            final_quotas[dst_cell] += 1
            remaining_cap[dst_cell] -= 1
            rem_def -= 1
            shortfall_transfers.append(
                {
                    "from_cell": f"{src_cell[0]}|pure={src_cell[1]}|req_py={src_cell[2]}",
                    "to_cell": f"{dst_cell[0]}|pure={dst_cell[1]}|req_py={dst_cell[2]}",
                    "transferred": 1,
                    "scope": scope,
                }
            )

    if sum(final_quotas.values()) != 12:
        raise PilotSelectionError(f"Final quota sum != 12: {sum(final_quotas.values())}")

    # Step 3: Deterministic selection with global size_tier balancing (no post-hoc replacement)
    selected: list[dict[str, Any]] = []
    used_ids: set[str] = set()
    tier_counts: Counter[str] = Counter({t: 0 for t in SIZE_TIER_PRIORITY})
    order = 0

    for cell in sorted(final_quotas.keys()):
        q = final_quotas[cell]
        if q <= 0:
            continue
        cell_pool = [c for c in by_cell[cell] if c.target_id not in used_ids]
        for _ in range(q):
            # Order tiers by (current selected count asc, priority small > medium > large)
            preferred_tiers = sorted(
                SIZE_TIER_PRIORITY,
                key=lambda t: (tier_counts[t], SIZE_TIER_PRIORITY.index(t)),
            )
            chosen: CandidateRecord | None = None
            chosen_reason = ""
            for t in preferred_tiers:
                tier_sub = [c for c in cell_pool if c.size_tier == t]
                if tier_sub:
                    tier_sub.sort(key=lambda c: c.sort_tuple)
                    chosen = tier_sub[0]
                    chosen_reason = (
                        "preferred_least_represented_tier"
                        if t == preferred_tiers[0]
                        else f"fallback_tier_from_{preferred_tiers[0]}_to_{t}"
                    )
                    break
            if chosen is None:
                raise PilotSelectionError(f"No available candidate left in cell {cell}")
            order += 1
            used_ids.add(chosen.target_id)
            cell_pool = [c for c in cell_pool if c.target_id != chosen.target_id]
            tier_counts[chosen.size_tier] += 1
            selected.append(
                {
                    "selection_order": order,
                    "target_id": chosen.target_id,
                    "canonical_name": chosen.canonical_name,
                    "canonical_version": chosen.canonical_version,
                    "artifact_group": chosen.artifact_group,
                    "has_pure_python_wheel": chosen.has_pure_python_wheel,
                    "has_requires_python": chosen.has_requires_python,
                    "sampling_cell": chosen.cell_label,
                    "rep_size_bytes": chosen.rep_size_bytes,
                    "size_tier": chosen.size_tier,
                    "tier_selection_reason": chosen_reason,
                    "stable_hash": chosen.stable_hash,
                    "design_weight": chosen.design_weight,
                    "stratum_id": chosen.stratum_id,
                    "sampling_group": chosen.sampling_group,
                    "release_requires_python": chosen.raw_row.get("release_requires_python", ""),
                    "files": chosen.raw_row.get("files", ""),
                }
            )

    if len(selected) != 12 or len({s["target_id"] for s in selected}) != 12:
        raise PilotSelectionError("Selected pilot does not contain 12 unique targets")

    def fmt_cell_dict(d: dict[tuple[str, str, str], int]) -> dict[str, int]:
        return {f"{k[0]}|pure={k[1]}|req_py={k[2]}": v for k, v in sorted(d.items())}

    audit = {
        "schema_version": "1.0",
        "program_version": __version__,
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "seed": seed,
        "input_csv": str(results_csv),
        "input_sha256": file_sha256(results_csv),
        "candidate_pool_count": candidate_count,
        "count_discrepancy_report": count_discrepancy_report,
        "size_tier_boundaries": {
            "small_count": t1,
            "medium_count": t2 - t1,
            "large_count": n_pool - t2,
        },
        "cell_capacities": fmt_cell_dict(capacities),
        "original_quotas": fmt_cell_dict(TARGET_QUOTAS),
        "final_quotas": fmt_cell_dict(final_quotas),
        "shortfall_transfers": shortfall_transfers,
        "selected_size_tier_counts": dict(tier_counts),
        "candidate_size_tiers": [
            {
                "target_id": c.target_id,
                "canonical_name": c.canonical_name,
                "canonical_version": c.canonical_version,
                "sampling_cell": c.cell_label,
                "rep_size_bytes": c.rep_size_bytes,
                "size_tier": c.size_tier,
                "stable_hash": c.stable_hash,
            }
            for c in sorted(candidates, key=lambda x: x.sort_tuple)
        ],
        "selected_targets": [
            {k: v for k, v in item.items() if k != "files"} for item in selected
        ],
        "non_claim": "12-target engineering pilot only; must NOT be used for population inference.",
    }
    return {"selected": selected, "audit": audit}


def write_pilot_outputs(
    results_csv: Path,
    output_dir: Path,
    seed: int = DEFAULT_SEED,
    expected_candidates: int | None = EXPECTED_CANDIDATE_COUNT,
    allow_candidate_count_mismatch: bool = False,
) -> dict[str, Any]:
    res = select_pilot_targets(
        results_csv=results_csv,
        seed=seed,
        expected_candidates=expected_candidates,
        allow_candidate_count_mismatch=allow_candidate_count_mismatch,
    )
    output_dir.mkdir(parents=True, exist_ok=True)
    pilot_csv = output_dir / "stage2_1_pilot_targets.csv"
    fieldnames = list(res["selected"][0].keys())
    with pilot_csv.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=fieldnames)
        w.writeheader()
        w.writerows(res["selected"])

    audit_json = output_dir / "stage2_1_pilot_audit.json"
    res["audit"]["output_pilot_csv"] = str(pilot_csv)
    res["audit"]["output_pilot_csv_sha256"] = file_sha256(pilot_csv)
    audit_json.write_text(json.dumps(res["audit"], indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    res["audit"]["output_audit_json_sha256"] = file_sha256(audit_json)
    # Re-write with audit json path noted (without self-referential hash loop)
    return {
        "pilot_csv": pilot_csv,
        "audit_json": audit_json,
        "pilot_csv_sha256": res["audit"]["output_pilot_csv_sha256"],
        "audit_json_sha256": res["audit"]["output_audit_json_sha256"],
        "selected_count": len(res["selected"]),
        "audit": res["audit"],
    }
