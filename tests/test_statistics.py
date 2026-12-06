import math
import sys
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT / "src"))

from stage2_framework.statistics import (
    estimate_paired_difference,
    estimate_single_environment,
    student_t_975,
)
from stage2_framework.yanked_and_not_found import (
    classify_not_found_root_cause,
    inspect_yanked_status,
    yanked_outcome_by_policy,
)


class TestStatisticsAndYanked(unittest.TestCase):
    def _synthetic_cohort(self):
        # 2 census rows (w=1, FPC=0) + 2 strata (N1=10, n1=4, w1=2.5; N2=20, n2=4, w2=5.0) => N_full = 32
        rows = [
            {"target_id": "c1", "sampling_group": "text_marker_census", "stratum_id": "census", "stratum_N_h": "2", "stratum_n_h": "2", "design_weight": "1"},
            {"target_id": "c2", "sampling_group": "text_marker_census", "stratum_id": "census", "stratum_N_h": "2", "stratum_n_h": "2", "design_weight": "1"},
        ]
        for i in range(4):
            rows.append({"target_id": f"s1_{i}", "sampling_group": "stratified_nonflag", "stratum_id": "h1", "stratum_N_h": "10", "stratum_n_h": "4", "design_weight": "2.5"})
        for i in range(4):
            rows.append({"target_id": f"s2_{i}", "sampling_group": "stratified_nonflag", "stratum_id": "h2", "stratum_N_h": "20", "stratum_n_h": "4", "design_weight": "5.0"})
        return rows

    def test_single_env_fpc_and_satterthwaite(self):
        rows = self._synthetic_cohort()
        u = {r["target_id"]: 1.0 for r in rows}
        u["s2_3"] = 0.0  # One metadata-unusable target in h2
        y = {r["target_id"]: 1.0 for r in rows}
        y["c2"] = 0.0
        y["s1_0"] = 0.0
        y["s2_2"] = 0.0
        y["s2_3"] = 0.0

        res = estimate_single_environment(rows, y, u)
        # Total y = 1*1 + 1*0 + 2.5*3 + 5.0*2 = 18.5; N_full = 32
        self.assertAlmostEqual(res["end_to_end"]["estimate"], 18.5 / 32.0)
        # N_U = 2 + 10 + 15 = 27
        self.assertAlmostEqual(res["weighted_domain_N_U"], 27.0)
        self.assertAlmostEqual(res["conditional_on_metadata_usable"]["estimate"], 18.5 / 27.0)

        # Verify exact FPC in stratum h1: (10/32)^2 * (1 - 4/10) * s2_1 / 4; s2_1 = 0.25
        v1 = ((10 / 32) ** 2) * 0.6 * 0.25 / 4.0
        # h2 has [1, 1, 0, 0] => mean=0.5, s2_2 = 1/3
        v2 = ((20 / 32) ** 2) * 0.8 * (1.0 / 3.0) / 4.0
        expected_var = v1 + v2
        expected_df = (expected_var ** 2) / ((v1 ** 2) / 3.0 + (v2 ** 2) / 3.0)
        self.assertAlmostEqual(res["end_to_end"]["variance"], expected_var, places=10)
        self.assertAlmostEqual(res["end_to_end"]["df_satterthwaite"], expected_df, places=8)

    def test_paired_difference_all_zero_degenerated(self):
        rows = self._synthetic_cohort()
        u = {r["target_id"]: 1.0 for r in rows}
        y_a = {r["target_id"]: 1.0 for r in rows}
        y_b = {r["target_id"]: 1.0 for r in rows}
        diff = estimate_paired_difference(rows, y_a, y_b, u)
        self.assertEqual(diff["end_to_end_paired_diff"]["estimate"], 0.0)
        self.assertTrue(diff["end_to_end_paired_diff"]["degenerated"])
        self.assertIsNone(diff["end_to_end_paired_diff"]["ci95"])

    def test_paired_difference_mixed_signs_and_zero_var_stratum(self):
        rows = self._synthetic_cohort()
        u = {r["target_id"]: 1.0 for r in rows}
        u["c2"] = 0.0
        y_a = {r["target_id"]: 1.0 for r in rows}
        y_b = {r["target_id"]: 1.0 for r in rows}
        # h1 has zero difference; h2 has +1 and -1; census c1 has -1 (zero sampling variance)
        y_b["c1"] = 0.0
        y_a["s2_0"] = 0.0  # d = +1
        y_b["s2_1"] = 0.0  # d = -1
        diff = estimate_paired_difference(rows, y_a, y_b, u)
        # Weighted sum d = -1 + 5*(1 - 1) = -1 => -1/32
        self.assertAlmostEqual(diff["end_to_end_paired_diff"]["estimate"], -1.0 / 32.0)
        self.assertFalse(diff["end_to_end_paired_diff"]["degenerated"])
        self.assertIsNotNone(diff["end_to_end_paired_diff"]["ci95"])
        # Only h2 has variance -> df_satterthwaite == n_2 - 1 == 3.0
        self.assertAlmostEqual(diff["end_to_end_paired_diff"]["df_satterthwaite"], 3.0, places=8)

    def test_insufficient_stratum_sample_size_raises(self):
        rows = [
            {"target_id": "only1", "sampling_group": "stratified_nonflag", "stratum_id": "h1", "stratum_N_h": "5", "stratum_n_h": "1", "design_weight": "5.0"}
        ]
        with self.assertRaises(ValueError):
            estimate_single_environment(rows, {"only1": 1.0}, {"only1": 1.0})

    def test_student_t_975_accuracy(self):
        self.assertAlmostEqual(student_t_975(1.0), 12.706204736, places=4)
        self.assertAlmostEqual(student_t_975(10.0), 2.228138852, places=4)

    def test_yanked_and_not_found_rules(self):
        # Empty file list must NOT imply all_files_yanked
        empty_chk = inspect_yanked_status(False, "[]")
        self.assertFalse(empty_chk["all_files_yanked"])
        self.assertFalse(empty_chk["strict_usable"])

        # Partial yanked still strict_usable
        part_chk = inspect_yanked_status(False, '[{"yanked": true}, {"yanked": false}]')
        self.assertTrue(part_chk["partial_files_yanked"])
        self.assertTrue(part_chk["strict_usable"])

        # Exact-pin requires measured result for yanked_release
        self.assertEqual(yanked_outcome_by_policy("yanked_release", "strict"), 0.0)
        with self.assertRaises(ValueError):
            yanked_outcome_by_policy("yanked_release", "exact_pin", exact_pin_installed=None)
        self.assertEqual(yanked_outcome_by_policy("yanked_release", "exact_pin", exact_pin_installed=True), 1.0)

        # NF_DELETED_POST_RELEASE never assigned without historical evidence
        self.assertEqual(classify_not_found_root_cause(200, "1.2.3", has_historical_pypi_evidence=False), "NF_UNRESOLVED")
        self.assertEqual(classify_not_found_root_cause(200, "1.2.3", has_historical_pypi_evidence=True), "NF_DELETED_POST_RELEASE")
        self.assertEqual(classify_not_found_root_cause(404, "1.2.3"), "NF_NON_PYPI_OR_MAPPING_ERR")


if __name__ == "__main__":
    unittest.main()
