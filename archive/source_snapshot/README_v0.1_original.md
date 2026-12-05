# PyPI Remediation Deployability Audit (prototype 0.1)

A reproducible research prototype that extracts explicit `fixed` events from OSV PyPI records and checks whether the declared release exists in PyPI and what distribution metadata it exposes.

## Scope and important limits

- Only `affected[].ranges[]` with `type == "ECOSYSTEM"` and an explicit `fixed` event are queried.
- `last_affected` is **not** converted into a fixed version. `limit` is **not** treated as a fix.
- `affected[].versions` is not treated as a repair list: it describes affected versions.
- The first version checks registry metadata, file types, yanked flags and `requires-python`. It does **not** yet prove installation succeeds on a particular machine or platform.
- PyPI JSON metadata is supplied at upload time and can differ from metadata inside the uploaded artifact. Preserve this distinction in analysis.
- The script records query/check time only indirectly through the run context; for a formal study, add a run manifest and archive raw responses before collecting the main dataset.

## Setup

Python 3.10+ recommended.

```bash
python -m venv .venv
# Windows: .venv\\Scripts\\activate
# macOS/Linux: source .venv/bin/activate
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

## Run

Download the current OSV PyPI database and audit all explicit fixed-version targets:

```bash
python audit.py --download --output output
```

Small smoke test (first 100 records, at most 20 targets):

```bash
python audit.py --download --limit-records 100 --limit-targets 20 --pause 0.2 --output smoke_output
```

Use an existing dump:

```bash
python audit.py --zip data/PyPI-all.zip --output output
```

## Output

- `remediation_audit.csv`: spreadsheet-friendly audit table.
- `remediation_audit.json`: structured output.

Key statuses:

- `found`: PyPI release endpoint returned metadata.
- `not_found`: release endpoint returned HTTP 404 at query time.
- `check_error`: request or parsing failed; this is missing evidence, not a negative result.

## Research cautions

1. A release existing in PyPI is not the same as being installable under every Python/platform constraint.
2. A release with no wheel may still be installable from an sdist if build requirements and toolchain are available.
3. A yanked release is not necessarily impossible to install when explicitly pinned.
4. A `requires-python` value on a file should be interpreted with the target Python version; this prototype reports it but does not yet adjudicate compatibility.
5. Do not infer that a package is vulnerable or safe from this remediation metadata audit alone.
6. For a publishable study, record the OSV dump timestamp, raw API response hashes, tool version, Python/pip versions, query time, and failures. Use a documented sampling frame and manual validation.

## Next planned module

A separate environment verifier will create isolated target environments and test resolver/download outcomes for a pre-registered matrix of Python versions and platforms. It must distinguish resolver success, artifact download, wheel installation, and source-build success.
