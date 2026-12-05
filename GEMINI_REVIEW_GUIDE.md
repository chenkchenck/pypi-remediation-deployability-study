# Gemini Independent Review Guide

You are the independent reviewer of this research repository. Do not assume ChatGPT's design is correct.

## Read first
1. `README.md`
2. `project/PROJECT_STATE.md`
3. `project/RESEARCH_OBJECTIVES.md`
4. `project/RESEARCH_DECISIONS.md`
5. `project/TODO.md`
6. `handoffs/latest_handoff.md`

Then inspect only the source/test files relevant to the assigned task. If the full repository cannot be ingested, state exactly which files were read and which were not.

## Research focus
The active line is the empirical deployability of OSV-declared PyPI fixed releases. Track B is paused; do not spend effort advancing it unless the owner explicitly reopens it.

## Review rules
- Verify code behavior from source and tests, not summaries.
- Do not invent papers, authors, DOI, results, or citations.
- Distinguish established facts, plausible risks, hypotheses, and recommendations.
- Challenge novelty claims against the closest prior work.
- Check OSV event semantics and PEP 440 carefully.
- Distinguish release existence, resolver success, download success, wheel installation, and sdist build.
- Treat timeouts, 429, 5xx, malformed responses, and infrastructure failures as unknown/check failures, not package failures.
- Never equate “no wheel” with “not installable”.
- Do not overwrite project files. Submit review notes under `reviews/gemini/` or as a proposed patch/PR.
- For every issue, include file/line or function, impact, reproduction/verification method, and suggested correction.

## Required review output
1. Files actually inspected.
2. Confirmed defects.
3. Potential methodological threats.
4. Novelty/related-work concerns.
5. Suggested tests or experiments.
6. Items that require external verification.
7. Overall recommendation: accept / revise / reject, with reasons.
