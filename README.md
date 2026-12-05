# PyPI Remediation Deployability Study

Research collaboration workspace for the Challenge Cup project, focused on the empirical deployability of PyPI vulnerability remediation targets declared in OSV advisories.

**Active scope:** Track A only. Track B is paused and retained only in the historical source archive.

## Start here
1. `project/PROJECT_STATE.md` — authoritative current status.
2. `project/RESEARCH_OBJECTIVES.md` — research questions and scope.
3. `project/RESEARCH_DECISIONS.md` — accepted decisions and rationale.
4. `project/TODO.md` and `project/ROADMAP.md` — work queue and gates.
5. `handoffs/latest_handoff.md` — compact context for a fresh ChatGPT/Gemini session.
6. `GEMINI_REVIEW_GUIDE.md` — instructions for independent review.

## Code
- Prototype: `src/pypi_remediation_audit/audit.py`
- Tests: `tests/test_parser.py`
- Dependencies: `requirements.txt`

Run tests:

```bash
python -m pip install -r requirements.txt
python -m unittest discover -s tests -v
```

The current tests cover four parser cases only. They do **not** establish successful full OSV ingestion, bulk PyPI collection, resolver compatibility, artifact download, installation, or source builds.

## Evidence policy
Never label a task DONE without a reproducible artifact, command, environment, and result. Distinguish missing evidence from negative outcomes. Preserve raw inputs and hashes. Do not invent paper metadata, citations, data, or experimental findings.

## Repository policy
Use `main` for accepted stable work. Use separate branches or pull requests for substantial changes. Gemini reviews should normally be written to `reviews/gemini/`; ChatGPT implementation notes to `reviews/chatgpt/`. The project owner makes final decisions.
