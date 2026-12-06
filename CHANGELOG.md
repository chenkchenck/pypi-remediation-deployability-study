# Changelog

## 0.2.8
- Fix generated import-smoke source escaping; compile generated remote code on the host before building the container command.
- Correct nested ABI-tagged `.so`/`.pyd` discovery to import the owning top-level package, while retaining root-level extension module mapping.
- Add an explicit `--include-yanked-exact-pin` option to `prepare_stage2.py`; wire the same workflow input into both full execution and the authoritative matrix queue.
- Reconcile the default 385-target full execution queue (383 metadata-usable + 2 yanked Exact-Pin targets) across all three Python versions; preserve the 383-target metadata-usable estimand distinction.
- Add five v0.2.8 regression tests, including generated-code compilation, namespace package syntax failure attribution, nested/root extension mapping, and 385-target merge-to-analysis synthetic integration.
- See `V0.2.8_REMEDIATION_REPORT.md` and `GEMINI_V0.2.8_INDEPENDENT_REVIEW.md`.

## 0.2.7
- Restore original wheel/sdist basenames in Layer B cache; bind SHA-256 sidecars to source URLs, support concurrent publication, and fail closed on different-content basename collisions.
- Align exporter and validator for post-install failures; preserve install success separately from end-to-end verification.
- Correct infrastructure exclusion and publish full-cohort sensitivity bounds; make paired missingness explicit.
- Improve target RECORD import discovery for namespace packages and ABI-tagged extensions.
- Prioritize explicit proxy denial over generic retry errors; enforce per-target completeness across Python matrices and integrate merge/analysis into full workflow.
- Add eight v0.2.7 contract regression tests; see V0.2.7_REMEDIATION_REPORT.md.


## 0.2.6
- Remediate import-smoke-test target selection, exporter/analyzer outcome semantics, partial JSONL tail handling, proxy cache concurrency/integrity/redirect checks, not_found cache integrity, PEP 440 prerelease classification, proxy infrastructure failure classification.
- Add design-based infrastructure sensitivity bounds and a three-Python matrix CSV merger.
- Explicitly retain limitations for PEP 517 dynamic build dependency capture, yanked Exact-Pin resolver semantics, complete evidence archival and untested Docker network boundaries.

## 0.2.5
- Core remediation baseline; see V0.2.5_CORE_REMEDIATION_NOTES.md.
