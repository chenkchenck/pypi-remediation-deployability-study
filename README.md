# PyPI Remediation Deployability — Stage 2.1 Framework v0.2.14

This repository contains an experimental framework for evaluating whether PyPI vulnerability-remediation targets can be acquired, resolved, built, installed, and smoke-tested across pinned Python environments.

## v0.2.14 scope (Execution-Scoped Audit Isolation & Release Consistency)

- **P1-A (Execution-Scoped Isolated Audit Logs — Option A)**: Each host-scheduled execution exclusively creates `executions/<execution_id>.jsonl` (`open("x")`, rejecting duplicate `execution_id`), and `layer_b_proxy.py` routes events without active/complete 5-field host identity to `unassociated_events.jsonl` so historical or unassociated events cannot contaminate unrelated executions. Unassociated denials occurring during an execution's UTC window still fail-closed that execution.
- **P2-B (Failure Classification & Evidence Preservation)**: `measurement_tool_error` takes precedence over `external_network_build_dependency` when both occur simultaneously, while `network_denied_events`, `measurement_tool_error`, `measurement_tool_error_reason`, and `network_denied_count` are all preserved across `pipeline.py`, `export_stage2_results.py`, `validate_stage2_results.py`, and `analyze_stage2.py`.
- **P2-A (Gateway Probe Semantics)**: `verify_layer_b_network_isolation.py` distinguishes `PASS`, `FAIL`, `NOT_SUPPORTED`, and `INCONCLUSIVE`; `ConnectionRefusedError` on the host gateway port 80 probe is reported as `INCONCLUSIVE`, never `PASS`.
- **P2-C (Stale Context Recovery)**: `ContainerSandboxRunner` clears any stale `active: True` `active_context.json` left by an abnormal exit before starting a new execution.
- **P1-B (Version & Release Consistency)**: All version markers (`__init__.py`, `pyproject.toml`, `prepare_stage2.py`, `layer_b_proxy.py` User-Agent, `README.md`, `CHANGELOG.md`, `TEST_REPORT.md`) are unified to `0.2.14`.

## Prior scopes (v0.2.9 – v0.2.13)

- **v0.2.13**: Host-authoritative proxy context binding (`active_context.json`), audit log integrity propagation to `measurement_tool_error`, HTTP 301/302 redirect isolation probes, independent `pip_report.json` file channel, Pilot 12-target guardrail, and GitHub Actions `ci_gate` (`SHA256SUMS.txt` + `compileall` + `unittest`).
- **v0.2.12**: See `V0.2.12_REMEDIATION_REPORT.md` for pip report capture, measurement-tool nonresponse, strict failure classification, and legacy JSONL forensic recovery.
- **v0.2.9**: Nine-stage execution state machine, Layer A SHA-256-verified HTTP download, Layer C dependency cache verification, deterministic Pilot selection, design-based statistical analysis, and `include_yanked_exact_pin` matrix support.

## Important limitations

- **This version is not approved for real untrusted package installation.** Docker network isolation, proxy egress restriction, IPv6 and Docker host-gateway boundaries still require real adversarial integration testing (`NOT TESTED` locally).
- Dynamic PEP 517 build-system dependencies are not independently and comprehensively inventoried. The evidence manifest marks this as `not_independently_captured`.
- `build_and_installation` remains a combined build-and-install stage. The `install` endpoint records that stage; `end_to_end_verified` additionally requires post-install import/evidence checks.
- The JSONL exporter converts records that exist; it does not fabricate missing target/environment cells. Completeness must be checked against the predeclared execution matrix.
- Import smoke checks compile target-owned Python sources and import mapped top-level modules; this does not guarantee runtime import success for every nested/optional submodule.
- Local unit tests and synthetic simulations are not empirical PyPI installation results.

## Local validation

```bash
python3 -m compileall -q src scripts tests
PYTHONPATH=src python3 -m unittest discover -s tests -v
sha256sum -c SHA256SUMS.txt
```

## Export results

```bash
python3 scripts/export_stage2_results.py \
  --results-jsonl output/stage2_1_pilot_run/stage2_results_shard0.jsonl \
  --output-csv output/stage2_1_pilot_run/stage2_results.csv
python3 scripts/validate_stage2_results.py --results output/stage2_1_pilot_run/stage2_results.csv
```

## GitHub Actions

The workflow runs `ci_gate` (`SHA256SUMS.txt`, `compileall`, `unittest`) before `not_found_audit`, `network_isolation_test`, `pilot`, and `full` tasks. Pilot/Full remain gated by `[ci_gate, network_isolation_test]`. Do not bypass that gate to run third-party package code until the Layer B security boundary is independently verified.
