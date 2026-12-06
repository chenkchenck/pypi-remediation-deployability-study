# v0.2.8 Local Test Report

- Unit tests: **47/47 passed** (`PYTHONPATH=src python -m unittest discover -s tests -v`).
- Compile: **passed** (`python -m compileall -q src scripts tests`).
- Five new v0.2.8 regression tests cover exact generated import-smoke source compilation and SyntaxError attribution, nested ABI extension mapping, root-level ABI extension mapping, and the default 385-target yanked Exact-Pin queue through three-Python merge and analysis.
- Real P2 plan generation with `--include-yanked-exact-pin`: 420 cohort records, 385 distinct execution targets, 1,155 environment rows, 2 yanked Exact-Pin targets.
- Workflow YAML parser smoke check: passed; not an actionlint or hosted GitHub Actions result.

## Not tested

- Docker network isolation and proxy/sandbox integration.
- Real PyPI artifact download, third-party installation, or untrusted build hooks.
- GitHub Actions hosted execution.
- 12-target Pilot or full experiment.

See `V0.2.8_REMEDIATION_REPORT.md` for scope, interpretation boundaries, and release gates.
