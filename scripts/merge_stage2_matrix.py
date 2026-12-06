#!/usr/bin/env python3
"""Merge per-Python Stage 2 CSVs and enforce unique target/environment keys."""
import argparse, csv, hashlib, json
from pathlib import Path

def main():
    ap=argparse.ArgumentParser(description=__doc__)
    ap.add_argument('--inputs', nargs='+', type=Path, required=True)
    ap.add_argument('--output', type=Path, required=True)
    ap.add_argument('--expected-python-versions', default='3.11,3.12,3.13')
    ap.add_argument('--expected-targets-csv', type=Path, help='Optional cohort/queue CSV; require exact target coverage')
    a=ap.parse_args(); rows=[]; seen=set(); versions=set(); hashes={}; fields=None
    for path in a.inputs:
        raw=path.read_bytes(); hashes[str(path)]=hashlib.sha256(raw).hexdigest()
        with path.open(encoding='utf-8-sig',newline='') as f:
            reader=csv.DictReader(f)
            if fields is None: fields=reader.fieldnames
            elif reader.fieldnames != fields: raise SystemExit(f'CSV schema mismatch: {path}')
            for row in reader:
                key=(row.get('target_id'),row.get('python_version'),row.get('platform_profile'))
                if not all(key) or key in seen: raise SystemExit(f'missing/duplicate environment key: {key}')
                seen.add(key); versions.add(key[1]); rows.append(row)
    expected=set(x.strip() for x in a.expected_python_versions.split(',') if x.strip())
    if versions != expected: raise SystemExit(f'Python matrix mismatch: expected={sorted(expected)} observed={sorted(versions)}')
    target_sets = {v: {r['target_id'] for r in rows if r['python_version'] == v} for v in expected}
    reference = target_sets[sorted(expected)[0]]
    for version, ids in sorted(target_sets.items()):
        if ids != reference:
            missing = sorted(reference - ids)[:20]
            extra = sorted(ids - reference)[:20]
            raise SystemExit(f'target coverage mismatch for Python {version}: missing={missing} extra={extra}')
    if a.expected_targets_csv:
        with a.expected_targets_csv.open(encoding='utf-8-sig', newline='') as f:
            queue_ids = {r.get('target_id','').strip() for r in csv.DictReader(f) if r.get('target_id','').strip()}
        if not queue_ids: raise SystemExit('expected target queue is empty or lacks target_id')
        for version, ids in sorted(target_sets.items()):
            if ids != queue_ids:
                raise SystemExit(f'queue coverage mismatch for Python {version}: missing={sorted(queue_ids-ids)[:20]} extra={sorted(ids-queue_ids)[:20]}')
    a.output.parent.mkdir(parents=True,exist_ok=True)
    with a.output.open('w',encoding='utf-8-sig',newline='') as f:
        w=csv.DictWriter(f,fieldnames=fields); w.writeheader(); w.writerows(sorted(rows,key=lambda r:(r['target_id'],r['python_version'],r['platform_profile'])))
    print(json.dumps({'rows':len(rows),'python_versions':sorted(versions),'target_count':len(reference),'input_sha256':hashes,'output':str(a.output)},indent=2))
if __name__=='__main__': main()
