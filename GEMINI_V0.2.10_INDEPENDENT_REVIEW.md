# Gemini Independent Adversarial Review — Stage 2.1 v0.2.10

Please perform a read-only, adversarial review of `stage2-framework-v0.2.10-pip-report-classification-repair.zip` and its `V0.2.10_REMEDIATION_REPORT.md`.

## Rules
- Do not modify the archive or repository.
- Do not run real third-party package installs, source builds, or untrusted build hooks.
- Distinguish static inspection, local unit tests, synthetic tests, legacy-log forensic recovery, and NOT TESTED integration claims.
- Independently reproduce counterexamples. Do not accept the remediation report as proof.
- Report P0/P1/P2 issues, exact file/line references, minimal reproductions, and Go / Conditional Go / No-Go recommendations separately for static package quality, Docker network smoke-test eligibility, 12-target pilot eligibility, and full experiment eligibility.

## Release identity
- Base: `stage2-framework-v0.2.9-export-contract-repair.zip`
- Base SHA-256: `7bb70568cb6d94b38ca5d0c9b325de2afde11a314df278007e66caf4f431f2eb`
- Release: v0.2.10

## Required audit targets

### A. pip report transport and parsing
1. Inspect `src/stage2_framework/host_runner.py` dependency-resolution wrapper. Confirm `pip --report` writes to a dedicated file, not stdout (`--report -` must be absent).
2. Confirm pip stdout/stderr are preserved independently and one sentinel is emitted only after reading a valid JSON report file.
3. Compile the generated wrapper source exactly as passed to `python -c`.
4. Confirm host parsing ignores all non-sentinel stdout lines and rejects missing, duplicate, malformed, or structurally invalid report sentinels.
5. Confirm report parsing never overwrites pip's real nonzero exit code, stderr, timeout, or OOM result. Specifically test return code 137 and a normal nonzero pip resolver result.
6. Review whether `/tmp/stage2-pip-report.json` is writable under the configured non-root user, read-only root filesystem, and tmpfs settings. Assess concurrent invocation isolation and stale report removal.
7. Confirm direct target artifact entries are excluded from runtime dependency manifests, while external dependencies preserve name/version/URL/filename/SHA-256 fields. Consider malformed URL/hash cases and duplicate report entries.

### B. failure classification and outcome contracts
1. Verify `external_network_build_dependency` requires explicit policy-denial evidence, and generic Git/GitHub references or connection failures cannot trigger it.
2. Check that untrusted pip report stdout/metadata cannot trigger infrastructure/resource/build/compatibility classes through incidental words such as `MemoryError`, `connection refused`, or `git clone`.
3. Verify diagnostic stderr, structured denial events, timeout flags, and OOM exit codes have correct precedence.
4. Verify `Requires a different Python` maps to `compatibility_failure`.
5. Verify PEP 517 / setup.py metadata hook syntax failures map to `build_failure`, not wheel compatibility.
6. Review `measurement_tool_error` propagation through `FAILURE_CATEGORIES`, pipeline records, JSONL resume logic, exporter, validator, and `scripts/analyze_stage2.py`.
7. Confirm measurement-tool nonresponse remains `install=not_started`, is not counted as package failure, causes the default analysis policy to fail closed, and is handled by `exclude_with_bounds` without an unjustified design-based CI.
8. Check that retry/resume does not mark measurement-tool errors as terminally complete and does not duplicate already completed successful cells.

### C. legacy JSONL audit utility
1. Inspect `scripts/audit_legacy_pip_reports.py` for safe JSON object extraction from mixed stdout; test braces in preceding/following log text, malformed JSON, multiple candidate objects, truncated reports, and false direct-artifact matches.
2. Verify canonicalized package name, exact version, exact artifact filename, and `file:///mnt/cache/` URL are all required for a target identity match.
3. Confirm this utility is read-only and never modifies the original JSONL or rewrites historical stage outcomes.
4. Confirm its inferred underlying pip exit status is clearly labeled as inferred from the legacy runner's control flow, not as a raw recorded exit code.

### D. regression coverage and preserved prior fixes
1. Review every newly added test assertion; ensure it tests the intended failure reason and contract, not just nonzero return codes.
2. Run the complete unit suite and compileall.
3. Confirm v0.2.7/v0.2.8 repairs remain intact: proxy cache basename/hash semantics, exporter/validator post-install behavior, infrastructure bounds, import smoke generated code and extension mapping, 385-vs-383 queue contract, exact matrix merge, not_found cache integrity, and PEP 440 classification.
4. Inspect workflow wiring and package version metadata for stale references.

## Legacy evidence claims to independently check
The supplied historical JSONL is not bundled in this source package. The report states its SHA-256 as `75ef43b8fe620dd467a6314db421e712ec454a0c328fdddd2a657cc406ba0c52`, with 36 rows. It claims 21/21 mixed-stdout pip reports were recovered with direct target identity verified, and revised evidence classification of 21 measurement-tool errors, 12 compatibility failures, and 3 metadata/build-hook failures. It further states that no row had a recorded `network_denied_events` entry. These are forensic claims, not synthetic unit-test claims; request the source JSONL if independent reproduction is required.

## Required output
Return:
- Severity-ranked findings with file paths, function names, line numbers, and minimal counterexamples.
- A test matrix: static / unit / synthetic / legacy-log forensic / real Docker / real PyPI install / hosted Actions.
- Any corrections needed in the remediation report.
- Separate GO / CONDITIONAL GO / NO-GO decisions for static quality, controlled Docker smoke test, 12-target pilot, and full experiment.
- Do not execute untrusted package build hooks or real installs.
