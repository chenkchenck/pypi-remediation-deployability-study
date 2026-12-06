#!/usr/bin/env python3
"""Run automated PyPI project-level precheck for the 33 P2 `not_found` targets."""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from stage2_framework.not_found_auditor import audit_not_found_targets


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--results", type=Path, required=True, help="Path to p2_target_results.csv")
    ap.add_argument("--output-csv", type=Path, required=True, help="Output CSV path for 33 not_found precheck")
    ap.add_argument("--cache-dir", type=Path, default=None, help="Optional directory to cache project JSONs")
    ap.add_argument("--timeout", type=float, default=20.0)
    ap.add_argument("--pause", type=float, default=0.2)
    ap.add_argument("--cache-ttl-hours", type=float, default=24.0, help="Maximum age of cached project JSON responses")
    ap.add_argument("--force-refresh", action="store_true", help="Ignore cached responses and fetch from PyPI")
    args = ap.parse_args()

    summary = audit_not_found_targets(
        results_csv=args.results,
        output_csv=args.output_csv,
        cache_dir=args.cache_dir,
        timeout=args.timeout,
        pause_seconds=args.pause,
        cache_ttl_seconds=max(0.0, args.cache_ttl_hours * 3600.0),
        force_refresh=args.force_refresh,
    )
    print(json.dumps(summary, indent=2, ensure_ascii=False))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
