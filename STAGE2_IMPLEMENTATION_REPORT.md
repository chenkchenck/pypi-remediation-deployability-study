# Stage 2.1 v0.2.0 Implementation Report

## 1. Implementation Status Matrix

### A. Implemented and Tested (Offline / Unit / Mock Verified)
- **12-target deterministic pilot selector** (`pilot_selector.py`, `select_stage2_pilot.py`): Verified on synthetic pools (determinism, intra-group shortfall, cross-group shortfall, `size_tier` balance, no duplicates, input anomaly detection) and executed twice on real `p2_target_results.csv` (344 candidates -> 12 targets, identical SHA-256 `9be36f69a73104f255b93972b08867571633e480ab11e5d55e22b89c5ad17389`, 4 small / 4 medium / 4 large).
- **Layer A pure HTTP downloader** (`layer_a_downloader.py`): Verified streaming SHA-256 verification and atomic temp-file replacement preserving existing files on failure.
- **9-stage state machine & unified schema** (`pipeline.py`, `failure_classifier.py`): Verified legal/illegal stage transitions, 10-category evidence-based failure classification, Layer C offline manifest verification, and 36-cell `MockSandboxRunner` execution (`run_stage2_pilot_mock.py`).
- **Statistical module** (`statistics.py`, `analyze_stage2.py`, `yanked_and_not_found.py`): Verified stratified SRSWOR + FPC, `certainty` census zero-variance, conditional domain ratio, Satterthwaite df + $t$-CI, paired cross-environment differences, zero-variance degeneration, and `yanked`/`not_found` rules.

### B. Implemented as Interfaces/Specs but NOT Verified in Real Sandbox/PyPI
- **Layer A live PyPI HTTP downloads**: Outbound internet is disabled in this VM; live PyPI file downloads were not executed.
- **Layer B MicroVM / Rootless+gVisor execution & read-only HTTPS proxy**: No Docker/gVisor/Firecracker daemon is available in this VM; container/VM execution and real dynamic PEP 517 dependency capture remain unverified in a live runtime.
- **Layer C real `--network=none` container replay**: Verified at the manifest/pipeline contract level, not with real `pip install` inside a live container.
- **Exact-Pin `yanked_release` installation (`sentry==22.11.0`, `apache-airflow==3.1.4`)**: Coded as requiring measured sandbox output; not yet executed.

### C. Not Yet Implemented
- Concrete `FirecrackerRunner` / `GVisorRunner` subprocess adapter and host-side read-only PyPI caching HTTP proxy server (intended for the target Linux execution host).

### D. Unverifiable in Current VM Environment
- Real OCI image digests for `python:3.11 / 3.12 / 3.13` (must be pinned on the host pulling from container registry).
- `pytest` CLI execution (`pytest` is not installed in this VM; `python3 -m unittest discover -s tests -v` was executed instead).
