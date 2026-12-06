# Gemini Independent Review Request — Stage 2.1 v0.2.8

Please perform a read-only, adversarial technical review of `stage2-framework-v0.2.8-import-full-matrix-repair.zip`.

## Rules
- Do not modify the archive or repository.
- Do not execute real third-party package installations or untrusted build hooks.
- Clearly distinguish static inspection, unit tests, synthetic/mock tests, and NOT TESTED integration claims.
- Independently reproduce counterexamples; do not accept the remediation report as proof.
- Focus on correctness of cross-module contracts, fail-closed behavior, and estimand definitions.

## Base and release identity
- Base: `stage2-framework-v0.2.7-contract-repair.zip`
- Base SHA-256: `77b4c919f5d90ae9cb9f7f2f5c3a5ab8e6535182a48fbeb78534bf2ebeb30cf1`
- Release: v0.2.8
- Report: `V0.2.8_REMEDIATION_REPORT.md`

## Required audit targets
1. `src/stage2_framework/host_runner.py`: inspect the generated raw f-string, independently compile the exact generated `import_smoke_test` source, and confirm the error attribution test detects a broken target file rather than a SyntaxError in the harness itself.
2. Import mapping: verify nested `.so`/`.pyd` paths map to the owning top-level package; root-level ABI-tagged extensions map to the root module; inspect namespace-package and RECORD path handling for false positives/negatives.
3. `scripts/prepare_stage2.py`: test default (without flag) and `--include-yanked-exact-pin` queue sizes and target identities. Confirm 383 usable plus 2 yanked becomes 385 execution targets only when requested.
4. `.github/workflows/stage2_run.yml`: confirm the same dispatch input controls both `run_stage2_host.py --include-yanked-exact-pin` and `prepare_stage2.py --include-yanked-exact-pin`; inspect shell interpolation and default behavior.
5. `scripts/merge_stage2_matrix.py`: test exact target coverage across all expected Python versions and reconciliation against the generated queue, including missing and extra yanked targets.
6. `scripts/analyze_stage2.py`: confirm the cohort estimand remains over metadata-usable targets while yanked Exact-Pin execution rows are handled explicitly and not misrepresented as metadata-usable outcomes.
7. Confirm v0.2.7 fixes remain intact: proxy wheel basename/Layer C compatibility, exporter/validator post-install failure contract, infrastructure sensitivity bounds, proxy denial precedence, not_found cache integrity, and PEP 440 classification.
8. Review all newly added tests for assertions that verify the intended failure reason, not merely a non-zero exit status.

## Local evidence claimed by this release
- `PYTHONPATH=src python -m unittest discover -s tests -v`: 47/47 passed (5 new v0.2.8 tests).
- `python -m compileall -q src scripts tests`: passed.
- Real P2 plan generation with `--include-yanked-exact-pin`: 385 distinct targets and 1,155 environment rows (three Python versions), including two yanked targets.
- Synthetic 385-target queue -> three Python result shards -> exact merge -> analysis: passed.
- Workflow YAML parser smoke check: passed; not an actionlint or GitHub-hosted workflow execution.

## Explicit NOT TESTED
- Real Docker `--internal` isolation or proxy/sandbox integration.
- Real PyPI downloads, third-party package installs, or untrusted build hooks.
- GitHub Actions hosted execution.
- 12-target Pilot and full experiment.

Please conclude separately on static package quality, isolated Docker network smoke-test eligibility, 12-target Pilot eligibility, and full-experiment eligibility. A passing local suite alone is not sufficient for GO.
