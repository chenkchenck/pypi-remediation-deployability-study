# PyPI Remediation Deployability — Stage 2 Framework 0.2.3

Stage 2.1 v0.2.3 addresses the independent review blockers B1 (network-layer egress enforcement), B2 (exact Layer A -> Layer B/C artifact SHA-256 identity binding), and B3 (workflow/input alignment).

## Key Guarantees

- **B1 (Network-Layer Isolation)**: Layer B containers attach ONLY to a Docker `--internal` bridge network (`--dns=127.0.0.1`) with a dual-homed `layer_b_proxy` sidecar container. Direct TCP (`1.1.1.1:80`, `169.254.169.254:80`), direct HTTP bypassing proxy env vars, and proxy `CONNECT`/non-PyPI requests are blocked and audited (`scripts/verify_layer_b_network_isolation.py`).
- **B2 (Exact Artifact Identity Binding)**: Layer A deterministically selects one artifact (`select_deterministic_artifact()`), verifies its SHA-256, mounts `/mnt/cache/<filename>:ro` into both Layer B and Layer C, verifies `SHA-256` immediately before `pip install --no-index /mnt/cache/<filename>`, and records `installed_artifact_filename`, `installed_artifact_sha256`, and `artifact_sha256_verified_before_install` in `evidence_manifest`.
- **B3 (Workflow & Inputs)**: `data/p2_target_results.csv` is included; `.github/workflows/stage2_run.yml` runs `network_isolation_test` as a mandatory `needs:` gate before `pilot` or `full`.

## Commands

Run local unit tests (no Docker required):

```bash
python3 -m unittest discover -s tests -v
```

Run real Docker network-layer egress isolation integration test (on Linux/GitHub Actions host):

```bash
python3 scripts/verify_layer_b_network_isolation.py \
  --image python:3.12-slim \
  --output output/network_isolation/network_isolation_report.json
```
