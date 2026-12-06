import csv
import json
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from stage2_framework.pilot_selector import PilotSelectionError, select_pilot_targets

FIELDNAMES = [
    "target_id", "canonical_name", "canonical_version", "usability_status",
    "has_malware_text_marker", "wheel_count", "sdist_count",
    "has_pure_python_wheel", "release_requires_python", "files",
    "design_weight", "stratum_id", "sampling_group",
]


def _make_row(idx: int, ag: str, pure: bool, req_py: bool, size: int, marker: bool = False, usable: bool = True) -> dict[str, str]:
    wc = "1" if ag in {"wheel_and_sdist", "wheel_only"} else "0"
    sc = "1" if ag in {"wheel_and_sdist", "sdist_only"} else "0"
    files = json.dumps([{"filename": f"pkg_{idx}-1.0.whl", "size": size, "yanked": False}])
    return {
        "target_id": f"tid_{idx:04d}",
        "canonical_name": f"synth-pkg-{idx:04d}",
        "canonical_version": f"1.0.{idx}",
        "usability_status": "usable" if usable else "not_found",
        "has_malware_text_marker": "True" if marker else "False",
        "wheel_count": wc,
        "sdist_count": sc,
        "has_pure_python_wheel": "True" if pure else "False",
        "release_requires_python": ">=3.11" if req_py else "",
        "files": files,
        "design_weight": "10.0",
        "stratum_id": "2024-2026|both|single",
        "sampling_group": "stratified_nonflag",
    }


def _write_csv(path: Path, rows: list[dict[str, str]]) -> Path:
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDNAMES)
        w.writeheader()
        w.writerows(rows)
    return path


class TestPilotSelector(unittest.TestCase):
    def _build_balanced_pool(self) -> list[dict[str, str]]:
        rows = []
        idx = 0
        cells = [
            ("sdist_only", False, False, 5),
            ("sdist_only", False, True, 5),
            ("wheel_and_sdist", False, False, 4),
            ("wheel_and_sdist", False, True, 4),
            ("wheel_and_sdist", True, False, 4),
            ("wheel_and_sdist", True, True, 4),
            ("wheel_only", False, False, 4),
            ("wheel_only", False, True, 4),
            ("wheel_only", True, False, 4),
            ("wheel_only", True, True, 4),
        ]
        for ag, pure, req_py, count in cells:
            for k in range(count):
                idx += 1
                rows.append(_make_row(idx, ag, pure, req_py, size=1000 * ((idx % 9) + 1)))
        return rows

    def test_determinism_and_no_duplicates_and_size_tier_balance(self):
        with tempfile.TemporaryDirectory() as td:
            p = _write_csv(Path(td) / "p2.csv", self._build_balanced_pool())
            r1 = select_pilot_targets(p, seed=20261205, expected_candidates=42)
            r2 = select_pilot_targets(p, seed=20261205, expected_candidates=42)
            ids1 = [x["target_id"] for x in r1["selected"]]
            ids2 = [x["target_id"] for x in r2["selected"]]
            self.assertEqual(ids1, ids2)
            self.assertEqual(len(ids1), 12)
            self.assertEqual(len(set(ids1)), 12)
            tiers = r1["audit"]["selected_size_tier_counts"]
            self.assertEqual(tiers, {"small": 4, "medium": 4, "large": 4})

    def test_quota_shortfall_intra_group_fallback(self):
        rows = []
        idx = 0
        # wheel_only|pure=False|req_py=True has 0; wheel_only|pure=True|req_py=True has extra capacity
        cells = [
            ("sdist_only", False, False, 4),
            ("sdist_only", False, True, 4),
            ("wheel_and_sdist", False, False, 2),
            ("wheel_and_sdist", False, True, 2),
            ("wheel_and_sdist", True, False, 2),
            ("wheel_and_sdist", True, True, 2),
            ("wheel_only", False, False, 1),
            ("wheel_only", False, True, 0),
            ("wheel_only", True, False, 1),
            ("wheel_only", True, True, 6),
        ]
        for ag, pure, req_py, count in cells:
            for _ in range(count):
                idx += 1
                rows.append(_make_row(idx, ag, pure, req_py, size=1000 * idx))
        with tempfile.TemporaryDirectory() as td:
            p = _write_csv(Path(td) / "p2.csv", rows)
            res = select_pilot_targets(p, seed=20261205, expected_candidates=24)
            self.assertEqual(len(res["selected"]), 12)
            transfers = res["audit"]["shortfall_transfers"]
            self.assertEqual(len(transfers), 1)
            self.assertEqual(transfers[0]["scope"], "same_artifact_group")
            self.assertEqual(transfers[0]["to_cell"], "wheel_only|pure=true|req_py=true")

    def test_cross_group_fallback_when_group_exhausted(self):
        rows = []
        idx = 0
        # Entire wheel_only group has only 2 targets total (needs 4 -> 2 must transfer cross-group)
        cells = [
            ("sdist_only", False, False, 10),
            ("sdist_only", False, True, 3),
            ("wheel_and_sdist", False, False, 2),
            ("wheel_and_sdist", False, True, 2),
            ("wheel_and_sdist", True, False, 2),
            ("wheel_and_sdist", True, True, 2),
            ("wheel_only", True, True, 2),
        ]
        for ag, pure, req_py, count in cells:
            for _ in range(count):
                idx += 1
                rows.append(_make_row(idx, ag, pure, req_py, size=500 * idx))
        with tempfile.TemporaryDirectory() as td:
            p = _write_csv(Path(td) / "p2.csv", rows)
            res = select_pilot_targets(p, seed=20261205, expected_candidates=23)
            self.assertEqual(len(res["selected"]), 12)
            cross = [t for t in res["audit"]["shortfall_transfers"] if t["scope"] == "cross_artifact_group"]
            self.assertEqual(len(cross), 2)

    def test_input_anomalies_raise_errors(self):
        rows = self._build_balanced_pool()
        with tempfile.TemporaryDirectory() as td:
            # 1. Candidate count mismatch raises unless allowed
            p1 = _write_csv(Path(td) / "mismatch.csv", rows)
            with self.assertRaises(PilotSelectionError):
                select_pilot_targets(p1, expected_candidates=344)

            # 2. All yanked files in a usable row raises
            bad_rows = list(rows)
            bad_rows[0] = dict(bad_rows[0])
            bad_rows[0]["files"] = json.dumps([{"filename": "x.whl", "size": 100, "yanked": True}])
            p2 = _write_csv(Path(td) / "all_yanked.csv", bad_rows)
            with self.assertRaises(PilotSelectionError):
                select_pilot_targets(p2, expected_candidates=42)

            # 3. Duplicate target_id raises
            dup_rows = list(rows) + [dict(rows[0])]
            p3 = _write_csv(Path(td) / "dup.csv", dup_rows)
            with self.assertRaises(PilotSelectionError):
                select_pilot_targets(p3, expected_candidates=43)


if __name__ == "__main__":
    unittest.main()
