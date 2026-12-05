# Experiments

Raw inputs should be immutable and hashed. Derived outputs must be rebuildable from raw inputs and code. Each run should include a manifest, logs, exact command, exit code, environment, dependency versions, and source commit.

Do not commit large raw OSV snapshots or package artifacts directly unless repository size and licensing/storage policies have been considered. Keep manifests and reproducible retrieval instructions in Git; use an appropriate data store for large artifacts.
