# v0.2.14 Local Test Report

- Command: `PYTHONPATH=src python3 -m unittest discover -s tests -v`
- Result: **104/104 passed** (92 baseline tests + 12 new v0.2.14 adversarial & synthetic E2E tests in `tests/test_v0214_execution_isolation.py`).
- Static compile: `python3 -m compileall -q src scripts tests` passed.
- Integrity check: `sha256sum -c SHA256SUMS.txt` passed.
- Coverage: Option A execution-scoped audit isolation (`executions/<execution_id>.jsonl` + `unassociated_events.jsonl`), duplicate `execution_id` fail-closed rejection, stale `active_context.json` recovery, simultaneous `network_denied_events` + `measurement_tool_error` preservation across classifier/pipeline/export/validate/analyze, 12-target permutation invariance, gateway `CONNECTION_REFUSED -> INCONCLUSIVE` semantics, and version metadata consistency (`0.2.14`).
- **NOT TESTED**: Real Docker `--internal` network isolation, real PyPI artifact downloads/installs, third-party package builds, and live GitHub Actions workflow execution are **NOT TESTED** in this sandbox and are not claimed.
