"""Test-only nine-stage transition checks. No real resource attestation or production input."""
from ledger import need,wire,digest

PLAN=('metadata_verification','artifact_acquisition','artifact_integrity_verification',
      'compatibility_inspection','dependency_resolution','dependency_acquisition',
      'build_and_installation','import_smoke_test','evidence_archival')
