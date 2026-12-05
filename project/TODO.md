# TODO

## P0 — Baseline hardening
- [ ] Review v0.1 implementation against OSV schema variants.
- [ ] Add tests for multiple affected ranges and preserve range/event indices.
- [ ] Validate raw fixed-version strings with `packaging.version.Version` without silently dropping invalid strings.
- [ ] Define typed statuses for no files, not found, HTTP error, invalid response, and successful metadata retrieval.
- [ ] Add HTTP timeout, retry/backoff, 429 handling, cache, and contact-aware User-Agent.
- [ ] Add raw PyPI response archive and response SHA-256.
- [ ] Add deterministic candidate-frame construction and sampling metadata.

## P1 — v0.2 ingestion/provenance
- [ ] Download OSV PyPI snapshot and record URL, UTC timestamp, headers, byte size, SHA-256.
- [ ] Record schema/source metadata and snapshot counts.
- [ ] Generate `run_manifest.json` with commit, OS/Python/dependency versions and input hashes.
- [ ] Preserve original OSV record and range/event context for each extracted target.
- [ ] Produce a complete candidate funnel with inclusion/exclusion reasons.

## P2 — Pilot data collection
- [ ] Define a pre-registered pilot sampling protocol.
- [ ] Run a small end-to-end pilot; save raw requests, logs, manifests, and failures.
- [ ] Manually inspect a documented subset.
- [ ] Audit request rates and service terms before scale-up.

## P3 — Environment verifier
- [ ] Specify isolated environment/container strategy.
- [ ] Separate resolver, download, wheel install, sdist build, and final install outcomes.
- [ ] Pin and record pip/build tooling.
- [ ] Define environment matrix and failure taxonomy.
- [ ] Add tests with controlled fixture packages or local test indexes.

## P4 — Research and paper
- [ ] Systematically review at least 30 relevant sources; verify original text and bibliographic metadata.
- [ ] Build a literature matrix and map closest prior work.
- [ ] Finalize RQs only after novelty and pilot gates.
- [ ] Predefine primary outcomes, denominators, exclusions, confidence intervals, and limitations.
