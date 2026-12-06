#!/usr/bin/env python3
"""Run an offline MockSandboxRunner end-to-end simulation over the 12x3=36 pilot cells.

Strictly for engineering pipeline verification; does NOT execute real packages or produce empirical rates.
"""
from __future__ import annotations

import argparse
import csv
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from stage2_framework.pipeline import run_target_in_environment, validate_stage_transitions
from stage2_framework.sandbox_runner import MockSandboxRunner, SandboxConfig

PRIMARY_PYTHONS = ("3.11", "3.12", "3.13")
MOCK_IMAGE_DIGESTS = {
    "3.11": "sha256:" + "11" * 32,
    "3.12": "sha256:" + "12" * 32,
    "3.13": "sha256:" + "13" * 32,
}


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--pilot-csv", type=Path, required=True)
    ap.add_argument("--output", type=Path, required=True)
    args = ap.parse_args()

    with args.pilot_csv.open("r", encoding="utf-8-sig", newline="") as f:
        pilot_rows = list(csv.DictReader(f))
    if len(pilot_rows) != 12:
        raise SystemExit(f"Expected 12 pilot targets, got {len(pilot_rows)}")

    runner = MockSandboxRunner()
    results = []
    for row in pilot_rows:
        for py in PRIMARY_PYTHONS:
            cfg = SandboxConfig(
                backend="mock_sandbox",
                image_digest=MOCK_IMAGE_DIGESTS[py],
                python_version=py,
            )
            res = run_target_in_environment(
                target=row,
                cfg=cfg,
                runner=runner,
                artifact_filename=f"{row['canonical_name']}-{row['canonical_version']}.mock",
                artifact_sha256="0" * 64,
                verify_layer_c_replay=True,
            )
            validate_stage_transitions(res["stage_status"])
            results.append(res)

    args.output.parent.mkdir(parents=True, exist_ok=True)
    payload = {
        "schema_version": "1.0",
        "mode": "MOCK_SIMULATION_ONLY_NOT_EMPIRICAL_DATA",
        "pilot_target_count": len(pilot_rows),
        "python_matrix": list(PRIMARY_PYTHONS),
        "total_cells": len(results),
        "runner_calls": len(runner.calls),
        "results": results,
    }
    args.output.write_text(json.dumps(payload, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    print(json.dumps({"total_cells": len(results), "output": str(args.output), "mode": payload["mode"]}, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
