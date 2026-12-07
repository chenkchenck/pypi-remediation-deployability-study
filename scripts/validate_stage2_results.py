#!/usr/bin/env python3
"""Validate Stage-2 outcome rows without interpreting missing outcomes as failures."""
from __future__ import annotations
import argparse, csv
from pathlib import Path

INCOMPLETE_FAILURE_CLASSES = {"infrastructure_error", "measurement_tool_error"}

ALLOWED = {
 "end_to_end_verified": {"not_started","success","failed"},
 "target_artifact_fetch": {"not_started","success","failed","not_applicable"},
 "dependency_resolution": {"not_started","success","failed","not_applicable"},
 "dependency_download": {"not_started","success","failed","not_applicable"},
 "build": {"not_started","success","failed","not_applicable"},
 "install": {"not_started","success","failed","not_applicable"},
 "import_smoke_test": {"not_started","success","failed","not_applicable","not_applicable_pending_import_mapping"}
}

def main() -> int:
 ap=argparse.ArgumentParser(description=__doc__); ap.add_argument('--results',type=Path,required=True); a=ap.parse_args()
 rows=list(csv.DictReader(a.results.open('r',encoding='utf-8-sig',newline='')))
 if not rows: raise SystemExit('No rows')
 keys=[(r['target_id'],r['python_version'],r['platform_profile']) for r in rows]
 if len(keys)!=len(set(keys)): raise SystemExit('Duplicate target/environment rows')
 errors=[]
 for i,r in enumerate(rows,2):
  for col,allowed in ALLOWED.items():
   if r.get(col) not in allowed: errors.append(f'line {i}: invalid {col}={r.get(col)!r}')
  if r.get('measurement_tool_error') == 'true':
   if r.get('failure_class') != 'measurement_tool_error':
    errors.append(f'line {i}: measurement_tool_error=true must map to failure_class=measurement_tool_error')
   if r.get('install') != 'not_started' or r.get('end_to_end_verified') != 'not_started':
    errors.append(f'line {i}: measurement_tool_error=true must remain not_started')
  if r.get('overall_status')=='installed_verified' and r.get('end_to_end_verified')!='success': errors.append(f'line {i}: installed_verified must map to end_to_end_verified=success')
  if r.get('failure_class') in INCOMPLETE_FAILURE_CLASSES and r.get('end_to_end_verified')!='not_started': errors.append(f'line {i}: infrastructure/tooling incomplete outcome must remain end_to_end_verified=not_started')
  if r.get('overall_status')=='failed' and r.get('failure_class') not in INCOMPLETE_FAILURE_CLASSES and r.get('end_to_end_verified')!='failed': errors.append(f'line {i}: package failure must map to end_to_end_verified=failed')
  if r.get('install')=='success' and r.get('target_artifact_fetch')!='success': errors.append(f'line {i}: install success without target artifact fetch success')
  if r.get('build')=='success' and r.get('target_artifact_fetch')!='success': errors.append(f'line {i}: build success without target artifact fetch success')
  if r.get('failure_class') and r.get('install')=='success' and r.get('failure_stage') not in {'import_smoke_test','evidence_archival'}:
   errors.append(f'line {i}: failure_class set despite install success before post-install stage')
  if r.get('overall_status') == 'installed_verified' and r.get('install') != 'success': errors.append(f'line {i}: installed_verified must map to install=success')
  if r.get('overall_status') == 'failed' and r.get('failure_class') in INCOMPLETE_FAILURE_CLASSES and r.get('install') != 'not_started': errors.append(f'line {i}: infrastructure/tooling incomplete outcome must remain not_started for the install endpoint')
  if r.get('overall_status') == 'failed' and r.get('failure_class') not in INCOMPLETE_FAILURE_CLASSES and r.get('failure_stage') not in {'import_smoke_test','evidence_archival'} and r.get('install') != 'failed': errors.append(f'line {i}: pre-install/post-build failure must map to install=failed')
  if r.get('overall_status') == 'failed' and r.get('failure_class') not in INCOMPLETE_FAILURE_CLASSES and r.get('failure_stage') in {'import_smoke_test','evidence_archival'} and r.get('install') != 'success': errors.append(f'line {i}: post-install package failure must preserve install=success')
 if errors: raise SystemExit('\n'.join(errors))
 print(f'VALID: {len(rows)} unique target-environment rows; not_started remains distinct from failed.')
 return 0
if __name__=='__main__': raise SystemExit(main())
