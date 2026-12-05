# Project State

**Snapshot date:** 2026-12-05  
**Active project:** Track A — PyPI remediation deployability  
**Track B:** PAUSED by project-owner decision; no active tasks.

## Research proposition
An OSV advisory's explicit `fixed` event is a declaration, not proof that the corresponding PyPI release can be resolved, downloaded, installed, or built in a specified Python/platform environment.

## Verified baseline
- The uploaded 2026-12-02 archive contains an A-line v0.1 prototype, project plan, research-integrity rules, literature leads, and a parser test file.
- The prototype reads OSV PyPI ZIP records, extracts explicit `fixed` events from `ECOSYSTEM` ranges, queries PyPI JSON release metadata, and exports CSV/JSON.
- The archived test record reports four parser tests passed.
- The current workspace re-ran those four tests after migration: **4 passed, exit code 0**.
- The source prototype is preserved at `src/pypi_remediation_audit/audit.py`; original notes are retained under `archive/source_snapshot/`.

## Not yet demonstrated
- Successful full OSV PyPI snapshot download and ingestion.
- A complete candidate-frame count or representative sample.
- Bulk PyPI metadata collection with raw-response archival.
- A validated run manifest and provenance chain.
- Real pip resolver/download/install/build experiments.
- Manual validation set and formal statistical results.
- A completed systematic literature review or a defensible novelty claim.

## Known v0.1 limitations to address
See `archive/source_snapshot/track_A_plan_2026-12-02.md`, section "v0.1 code review risks". Key items include range/event context preservation, PEP 440 validation, raw response caching, explicit status types, run manifests, deterministic sampling, rate limiting/retries, and isolation of environment tests.

## Current working status
- Repository workspace structure: PREPARED LOCALLY; remote GitHub repository not yet created.
- Prototype migration: DONE.
- Baseline parser tests: DONE (4/4).
- v0.2 ingestion/provenance implementation: TODO.
- Isolated environment verifier: TODO.
- B line: PAUSED.

## Immediate next milestone
Complete a code audit and test expansion for v0.1, then implement a provenance-first v0.2 ingestion pipeline before running large-scale queries.
