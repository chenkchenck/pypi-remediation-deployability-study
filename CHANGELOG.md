# Changelog

## v0.2.3 (2026-12-06) — B1 Network Egress Enforcement & B2 Exact Artifact Identity Binding
### Fixed
- **B1 (Layer B network-layer egress enforcement)**:
  - `SandboxConfig.validate()` now requires `internal_network_name` whenever `proxy_url` is configured for `ephemeral_vm_docker` or `rootless_gvisor`.
  - `build_layer_b_container_args()` attaches Layer B containers exclusively to `--network=<internal_network_name>` (`--internal` bridge with zero external gateway) and `--dns=127.0.0.1`.
  - `scripts/run_stage2_host.py` runs `layer_b_proxy` as a dual-homed sidecar container and executes `scripts/verify_layer_b_network_isolation.py` as a mandatory pre-flight gate before any untrusted package runs.
  - Added `scripts/verify_layer_b_network_isolation.py` (adversarial Docker integration test verifying direct TCP `1.1.1.1:80`, `169.254.169.254:80`, direct HTTP ignoring proxy, proxy `403` on non-PyPI HTTP and `CONNECT`, and `200` on PyPI `/simple/pip/`).
- **B2 (Exact Layer A -> Layer B/C artifact identity binding)**:
  - Added `select_deterministic_artifact()` in `src/stage2_framework/layer_a_downloader.py`.
  - `ContainerSandboxRunner` now passes `/mnt/cache/<artifact_filename>` (mounted `:ro` in both Layer B and Layer C) instead of `name==version` index resolution, and verifies `SHA-256 == expected_sha256` immediately before `pip install --no-index --find-links=/mnt/offline_cache /mnt/cache/<artifact_filename>`.
  - `pipeline.py` enforces `VERIFIED_ARTIFACT_SHA256=<sha256>` in non-mock `build_and_installation` output and records `installed_artifact_filename`, `installed_artifact_sha256`, `artifact_selection_rule`, and `artifact_sha256_verified_before_install` in `evidence_manifest`.
- **B3 / Workflow & Input Alignment**:
  - Bundled `data/p2_target_results.csv` inside the framework package and updated `.github/workflows/stage2_run.yml` with `network_isolation_test` job (`needs: network_isolation_test` on `pilot` and `full`) and input CSV existence checks.

## v0.2.2 (2026-12-06) — GitHub Actions Ephemeral VM Adaptation
- Added `.github/workflows/stage2_run.yml`, `ephemeral_vm_docker` backend, per-cell `site_mounts`, `top_level.txt` import discovery, and reverse-proxy `/simple/` rewriting.

## v0.2.1 (2026-12-05) — Gap 1 Host Execution & Audit Tooling
- Added `not_found_auditor.py`, `layer_b_proxy.py`, `host_runner.py`, `run_stage2_host.py`, and `tests/test_gap1_host_tooling.py`.

## v0.2.0 (2026-12-05)
- Initial Stage 2.1 engineering pilot selector, Layer A pure-HTTP downloader, 9-stage state machine, failure classifier, yanked/not_found taxonomy, and Satterthwaite $t$-CI + paired difference statistics.
