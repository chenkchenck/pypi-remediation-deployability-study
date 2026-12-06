# Stage 2 Framework v0.2.3 — Test & Verification Report

## Automated Local Checks (Executed in Sandbox)
- **Syntax Compilation**: `python3 -m compileall -q src scripts tests` -> Exit code `0`
- **Archive Integrity**: `sha256sum -c SHA256SUMS.txt` -> All entries `OK`
- **Unit Test Suite (`unittest`)**: `python3 -m unittest discover -s tests -v` -> **25/25 PASSED**
  - `tests/test_gap1_host_tooling.py` (5 tests):
    - `test_not_found_auditor_triage_and_dedup`: deduplicated PyPI JSON auditing and 5-class triage.
    - `test_layer_b_proxy_blocks_non_pypi_http_and_connect`: Layer B proxy rejects non-PyPI HTTP (`403`) and HTTPS `CONNECT` (`403`) and logs `network_denied`.
    - `test_sandbox_config_requires_internal_network_when_proxy_set`: verifies `SandboxConfig.validate()` rejects Layer B proxy without `internal_network_name`.
    - `test_exact_artifact_binding_and_deterministic_selection`: verifies `select_deterministic_artifact()` deterministic wheel/sdist selection.
    - `test_container_sandbox_runner_exact_binding_and_internal_network`: verifies `--network=<internal_network>`, `--dns=127.0.0.1`, `/mnt/cache/<exact_artifact>` binding across Layer B/C, pre-install SHA-256 verification marker, and `evidence_manifest` fields.
  - `tests/test_layer_a_downloader.py` (2 tests)
  - `tests/test_pilot_selector.py` (4 tests)
  - `tests/test_pipeline_and_runner.py` (5 tests)
  - `tests/test_prepare_stage2.py` (3 tests)
  - `tests/test_statistics.py` (6 tests)

## Not Executed Locally (Requires Docker Host / GitHub Actions Runner)
- `scripts/verify_layer_b_network_isolation.py` (adversarial Docker `--internal` network + sidecar proxy integration test) was not executed locally because this sandbox has no Docker daemon or outbound internet. It is wired as the mandatory `network_isolation_test` job (`needs: network_isolation_test` on `pilot` and `full`) in `.github/workflows/stage2_run.yml`.
