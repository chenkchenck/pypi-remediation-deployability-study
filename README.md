# PyPI Remediation Deployability — Stage 2.1 Framework v0.2.8

This repository contains an experimental framework for evaluating whether PyPI vulnerability-remediation targets can be acquired, resolved, built, installed, and smoke-tested across pinned Python environments.

## v0.2.8 scope

- Nine-stage execution state machine and container runner adapter.
- Deterministic target/artifact selection and Layer A SHA-256-verified HTTP download.
- Layer C dependency cache verification that fails closed when an expected SHA-256 is missing or mismatched.
- URL-path-based dependency filename extraction, excluding query and fragment strings.
- Per-cell recording for artifact selection/download failures; infrastructure failures remain retryable.
- TTL-bounded not_found project metadata cache with cache hit/miss reporting and force-refresh support.
- Safe truncation recovery for a partial final JSONL line.
- JSONL-to-analysis-CSV export with source/dependency manifest hashes and latest-attempt selection.
- Deterministic Pilot selection and design-based statistical analysis utilities.
- Import-smoke generated code is host-compiled before execution; nested ABI extensions map to their owning top-level package.
- Full-matrix planning and execution share the `include_yanked_exact_pin` switch: default workflow input includes the two yanked Exact-Pin targets in all three Python queues (385 targets; 1,155 cells), while metadata-usable estimands remain defined over the 383 usable targets.

## Important limitations

- **This version is not approved for real untrusted package installation.** Docker network isolation, proxy egress restriction, IPv6 and Docker host-gateway boundaries still require real adversarial integration testing.
- Dynamic PEP 517 build-system dependencies are not independently and comprehensively inventoried. The evidence manifest marks this as `not_independently_captured`.
- `build_and_installation` remains a combined build-and-install stage. The `install` endpoint records that stage; `end_to_end_verified` additionally requires post-install import/evidence checks.
- The JSONL exporter converts records that exist; it does not fabricate missing target/environment cells. Completeness must be checked against the predeclared execution matrix.
- Import smoke checks compile target-owned Python sources and import mapped top-level modules; this does not guarantee runtime import success for every nested/optional submodule.
- Local unit tests and synthetic simulations are not empirical PyPI installation results.

## Local validation

```bash
python3 -m compileall -q src scripts tests
python3 -m unittest discover -s tests -v
```

## Export results

```bash
python3 scripts/export_stage2_results.py \
  --results-jsonl output/stage2_1_pilot_run/stage2_results_shard0.jsonl \
  --output-csv output/stage2_1_pilot_run/stage2_results.csv
python3 scripts/validate_stage2_results.py --results output/stage2_1_pilot_run/stage2_results.csv
```

## GitHub Actions

The workflow can run metadata-only `not_found_audit`, Docker network preflight, Pilot, and Full tasks. Pilot inputs are generated at runtime. Pilot/Full remain gated by the network preflight job. Do not bypass that gate to run third-party package code until the Layer B security boundary is independently verified.
