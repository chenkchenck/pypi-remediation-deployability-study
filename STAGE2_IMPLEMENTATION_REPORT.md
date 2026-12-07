# Stage 2.1 Implementation Report — v0.2.5

This report describes the v0.2.5 core remediation package.

## Implemented in this revision
- Dependency cache filename parsing uses URL path components.
- Offline replay verification requires a valid expected SHA-256 and matching cached digest.
- Dependency resolution report parse errors are explicit failures.
- Per-cell artifact selection/download exceptions are recorded instead of silently skipped or terminating all cells.
- JSONL results can be exported to a validated analysis CSV with provenance hashes.

## Limitations
- The `build_and_installation` stage is still combined; failure cannot currently be attributed to build versus pip install without inspecting stage logs.
- Dynamic PEP 517 build dependencies are not independently and comprehensively inventoried.
- This revision has not been run on GitHub Actions or Docker.
- Layer B proxy and network isolation are not approved for real untrusted package execution.


## v0.2.12 evidence-chain repair

Structured proxy_audit.jsonl association is required for external_network_build_dependency. Untrusted container streams cannot alone establish network policy denials. See CHANGELOG.md and tests/test_proxy_audit_association.py.
