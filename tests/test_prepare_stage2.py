import importlib.util
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

spec = importlib.util.spec_from_file_location("prepare", ROOT / "scripts" / "prepare_stage2.py")
mod = importlib.util.module_from_spec(spec)
spec.loader.exec_module(mod)

spec2 = importlib.util.spec_from_file_location("analyze", ROOT / "scripts" / "analyze_stage2.py")
analyze = importlib.util.module_from_spec(spec2)
spec2.loader.exec_module(analyze)


class TestPrepareAndAnalyzeCompat(unittest.TestCase):
    def test_artifact_groups_are_mutually_exclusive(self):
        self.assertEqual(mod.artifact_group({"wheel_count": "2", "sdist_count": "1"}), "wheel_and_sdist")
        self.assertEqual(mod.artifact_group({"wheel_count": "2", "sdist_count": "0"}), "wheel_only")
        self.assertEqual(mod.artifact_group({"wheel_count": "0", "sdist_count": "1"}), "sdist_only")
        self.assertEqual(mod.artifact_group({"wheel_count": "0", "sdist_count": "0"}), "no_classified_artifact")

    def test_parse_int_handles_empty_and_float(self):
        self.assertEqual(mod.parse_int(""), 0)
        self.assertEqual(mod.parse_int("3.0"), 3)

    def test_domain_ratio_and_end_to_end_are_distinct(self):
        rows = [
            {"target_id": "a", "sampling_group": "text_marker_census", "design_weight": "1", "stratum_id": "", "stratum_N_h": "", "stratum_n_h": ""},
            {"target_id": "b", "sampling_group": "text_marker_census", "design_weight": "1", "stratum_id": "", "stratum_N_h": "", "stratum_n_h": ""},
            {"target_id": "c", "sampling_group": "text_marker_census", "design_weight": "1", "stratum_id": "", "stratum_N_h": "", "stratum_n_h": ""},
        ]
        out = analyze.estimate(rows, {"a": 1.0, "b": 0.0, "c": 0.0}, {"a": 1.0, "b": 1.0, "c": 0.0})
        self.assertAlmostEqual(out["end_to_end"]["estimate"], 1 / 3)
        self.assertAlmostEqual(out["conditional_on_metadata_usable"]["estimate"], 0.5)
        self.assertTrue(out["end_to_end"]["degenerated"])


if __name__ == "__main__":
    unittest.main()
