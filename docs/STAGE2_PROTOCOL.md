# Stage 2 protocol (framework 0.1.0)

## Scope and estimands

The first-stage sample contains 420 targets: 41 certainty-sampled text-marker targets and 379 probability-sampled targets from 15 strata. Stage 2 executes the 383 targets classified `usable` by the current PyPI release-metadata endpoint. The other 37 remain in the cohort file and must not disappear from the full-frame endpoint.

Report two different quantities:

1. **Conditional environment reachability** among the metadata-usable domain. This is a domain/ratio estimand using the original first-stage design weights; it is not the unweighted success fraction among the 383.
2. **End-to-end PyPI-specific reachability** from the full OSV-derived finite frame. Define the composite binary outcome on all 420 sampled targets; metadata-unusable targets are zero only for this explicitly current-PyPI-specific endpoint. Recompute first-stage design variance for this composite outcome. Do not multiply 91.60% by an unweighted second-stage rate.

The 41 certainty rows remain a separate census component. The 379 non-marker rows retain their stratum identifiers, `N_h`, `n_h`, and `N_h/n_h` weights.

## Mutually exclusive artifact groups

Use `wheel_and_sdist`, `wheel_only`, `sdist_only`, and `no_classified_artifact` as mutually exclusive categories derived from the file counts. Keep `has_pure_python_wheel` as an independent binary feature; it is not a category and may overlap with the above groups.

## Environment matrix

The default planning matrix is Python 3.11, 3.12, and 3.13 on a recorded Linux x86-64 glibc container profile. Record the exact container image digest, Python and pip versions, architecture, libc version, and wheel tags in actual runs. The matrix is a controlled primary environment set, not a claim that it covers every user platform.

## Required outcome stages

Record each independently: target artifact fetch; dependency resolution; dependency download; source build; install; post-install import/entry-point smoke test. Keep `not_started`, `not_applicable`, and `failed` distinct. An import test requires a separately reviewed import-name/entry-point mapping; distribution names are not necessarily import names.

## Execution safety

Never build/install arbitrary source distributions on the analyst's host. Use disposable containers/VMs with no secrets, non-root users, CPU/memory/PID/disk/time limits, read-only base filesystem where feasible, isolated temp directories, and complete logs. Prefer a two-phase workflow: acquire and hash target artifacts in a restricted fetch stage; execute build/install in a disposable sandbox. If build isolation needs build dependencies, record how those dependencies were acquired and hashed. Do not claim `pip --dry-run` is download-free or side-effect-free.

## Failure taxonomy

Use a primary mutually exclusive failure class plus optional secondary flags:

- `python_or_platform_incompatible`
- `dependency_resolution_failed`
- `dependency_download_failed`
- `target_artifact_download_failed`
- `source_build_failed`
- `install_failed`
- `post_install_verification_failed`
- `infrastructure_or_timeout`
- `not_attempted`

A wheel incompatibility is not a target failure when an sdist fallback is available. Record partial reachability by environment; do not collapse one failed matrix cell into universal unavailability.

## Reproducibility

Preserve source result SHA-256, plan SHA-256, exact command, UTC timestamps, container digest, tool versions, target artifact URL and SHA-256, dependency lock/report, stdout/stderr, exit code, retry history, and final stage outcomes. Do not overwrite previous runs; assign a run ID and append immutable result rows.

## Limits

This framework creates and validates plans/results only. It does not infer historical artifact availability, downstream dependency constraints, or broad ecosystem installability from current PyPI metadata.
