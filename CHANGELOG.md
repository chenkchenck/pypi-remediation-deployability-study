# Changelog

## 0.2.14 — Execution-Scoped Audit Isolation & Release Consistency

### P1-A — Per-execution isolated proxy audit logs (Option A)

- `src/stage2_framework/proxy_audit.py`: Added `execution_audit_log_path`, `create_execution_audit_log` (exclusive `open("x")` creation, rejecting duplicate `execution_id` with `duplicate_execution_id`), `clear_stale_active_context`, and `count_unassociated_denials_in_window`.
- `src/stage2_framework/layer_b_proxy.py`: Added `--audit-dir` / `audit_dir`; events with active complete 5-field host identity (`execution_id`, `run_id`, `target_id`, `python_version`, `stage`) route to `executions/<execution_id>.jsonl`, while inactive or incomplete events route to `unassociated_events.jsonl` so they cannot contaminate unrelated executions.
- `src/stage2_framework/host_runner.py` & `scripts/run_stage2_host.py`: Passed `proxy_audit_dir` / `--audit-dir`, exclusively pre-created `executions/<execution_id>.jsonl`, failed closed on duplicate `execution_id` (`exit_code=70`, `measurement_tool_error=True`), and checked `unassociated_events.jsonl` within the execution UTC window.

### P2-B — Simultaneous denial + measurement_tool_error classification & export

- `src/stage2_framework/failure_classifier.py`: `measurement_tool_error` takes precedence over `external_network_build_dependency`, while preserving network denial details in the rationale when both are present.
- `src/stage2_framework/pipeline.py`: Preserved `measurement_tool_error` and `measurement_tool_error_reasons` in `evidence_manifest` alongside `network_denied_events`.
- `scripts/export_stage2_results.py` & `scripts/validate_stage2_results.py`: Added `measurement_tool_error` and `network_denied_count` columns and enforced consistency (`install="not_started"`, `end_to_end_verified="not_started"` on tool errors).

### P2-A — Gateway probe semantics

- `scripts/verify_layer_b_network_isolation.py`: Added `classify_gateway_probe_outcome`; host-gateway `ConnectionRefusedError` maps to `INCONCLUSIVE` rather than `PASS`, distinguishing `PASS`, `FAIL`, `NOT_SUPPORTED`, and `INCONCLUSIVE`.

### P2-C — Crash / stale context recovery

- `src/stage2_framework/host_runner.py`: Clears any stale `active: True` `active_context.json` before starting a new execution.

### P1-B — Version & release consistency

- Unified all version markers to `0.2.14` (`__init__.py`, `pyproject.toml`, `prepare_stage2.py`, `layer_b_proxy.py` User-Agent, `README.md`, `CHANGELOG.md`, `TEST_REPORT.md`).

## 0.2.13 — Evidence Integrity & CI Gate Repair

- Added host-authoritative `active_context.json` identity binding in `layer_b_proxy.py` and `host_runner.py`.
- Propagated audit log integrity errors (`missing`, `truncated_or_corrupt`, `malformed`, `identity_mismatch`) to `measurement_tool_error`.
- Added HTTP 301/302 redirect isolation probes and block-mechanism classification to `scripts/verify_layer_b_network_isolation.py`.
- Switched `pip --report` capture to an independent host-mounted file channel (`pip_report.json`), immune to stdout/stderr spoofing.
- Added `ci_gate` job to `.github/workflows/stage2_run.yml` and fixed `SHA256SUMS.txt` paths.

## 0.2.12 — Security evidence-chain repair (proxy denial association)

### P0 — Structured Layer B proxy denials are the only authority for external_network_build_dependency

- Added `src/stage2_framework/proxy_audit.py` for trusted reading of `proxy_audit.jsonl`.
- Correlation fields: `run_id`, `target_id`, `python_version`, `stage`, `execution_id`, exclusive time window.
- Handles missing log, empty log, truncated final line, malformed JSON, and duplicate `event_id`.
- Cross-target / cross-Python / cross-stage events are rejected when identity fields disagree.
- `ContainerSandboxRunner` now reads the host-side audit log after each stage and binds matching denials to `SandboxStepResult.network_denied_events`.
- `classify_failure` no longer treats forged stdout/stderr text such as `Blocked by Stage 2 Layer B PyPI allowlist proxy` as policy evidence.
- Layer B proxy audit events gain optional correlation fields from `STAGE2_*` environment variables and always include `event_id` + `utc`.
- Adversarial unit tests cover forged 403 text, git clone mentions, CONNECT text, real matched events, other-target/python/stage leakage, truncation, missing log, malformed JSON, duplicate event ids, and forged identity fields.

### P0 — Network isolation probe coverage

- `scripts/verify_layer_b_network_isolation.py` adds IPv6 external direct-TCP and default-gateway host probes.
- Status values distinguish `PASS`, `FAIL`, and `NOT_SUPPORTED` (IPv6/gateway unavailability is not treated as isolation proof).

### Version metadata

- Unified version markers to `0.2.12` (`pyproject.toml`, `__init__.py`, proxy User-Agent, runner_version).

## 0.2.11 — Proxy denial text match + dry-run report separation (prior)

See `V0.2.11_AUDIT_AND_REMEDIATION_REPORT.md`.
