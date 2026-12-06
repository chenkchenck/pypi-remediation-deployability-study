#!/usr/bin/env python3
"""Select the deterministic 12-target Stage 2.1 engineering pilot from P2 results."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from stage2_framework.pilot_selector import DEFAULT_SEED, EXPECTED_CANDIDATE_COUNT, write_pilot_outputs


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--results", type=Path, required=True, help="Path to p2_target_results.csv")
    ap.add_argument("--output", type=Path, required=True, help="Output directory for pilot CSV and audit JSON")
    ap.add_argument("--seed", type=int, default=DEFAULT_SEED)
    ap.add_argument("--expected-candidates", type=int, default=EXPECTED_CANDIDATE_COUNT)
    ap.add_argument("--allow-mismatch", action="store_true")
    args = ap.parse_args()

    out = write_pilot_outputs(
        results_csv=args.results,
        output_dir=args.output,
        seed=args.seed,
        expected_candidates=args.expected_candidates,
        allow_candidate_count_mismatch=args.allow_mismatch,
    )
    print(
        json.dumps(
            {
                "pilot_csv": str(out["pilot_csv"]),
                "pilot_csv_sha256": out["pilot_csv_sha256"],
                "audit_json": str(out["audit_json"]),
                "audit_json_sha256": out["audit_json_sha256"],
                "selected_count": out["selected_count"],
                "selected_size_tier_counts": out["audit"]["selected_size_tier_counts"],
            },
            indent=2,
            ensure_ascii=False,
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
