# Independent Review Request — Stage 2.1 v0.2.5

Please review the v0.2.5 changes independently. Do not assume the implementation is correct because local tests pass.

Focus areas:
1. `dependency_filename()` URL parsing, cache identity and fail-closed SHA-256 checks.
2. Whether `run_stage2_host.py` records every target/Python cell when artifact selection or download fails, and whether resume logic handles partial JSONL safely.
3. Whether `export_stage2_results.py` maps the 9-stage JSONL state to the analysis CSV without conflating semantics or silently dropping missing cells.
4. Whether the workflow reliably generates pilot inputs and exports results even after partial failure.
5. What instrumentation is needed to capture dynamic PEP 517 build dependencies with package identity and hashes.
6. Do not certify Layer B security. Redirect handling, proxy egress restriction, IPv6 and host-gateway boundaries remain explicitly open.

Return findings by severity with file/line references, reproduction steps, and tests. Distinguish verified facts from assumptions.
