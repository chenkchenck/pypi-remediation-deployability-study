"""Pipeline evidence for the internal synthetic dependency control only."""
import csv
import hashlib
import json
import os
import subprocess
import sys
from stage_review import require

def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def validate(cell,stages,dep):
    rows=cell['records']
    result=cell['pipeline']
    evidence=result['evidence_manifest']
    logs=evidence['stage_logs']
    require(cell['synthetic'] is True and cell['production_eligible'] is False and cell['attempt']=='1','scope')
    require(result['target_id']==cell['target_id'] and result['python_version']==cell['key'][1]
            and result['image_digest']==cell['image'].split('@')[1]
            and result['artifact_sha256']==cell['target']['artifact_sha256'],'binding')
    require(len(stages)==9 and [r['stage'] for r in rows]==stages and set(logs)==set(stages)
            and len({r['execution_id'] for r in rows})==9,'stage set')
    require(result['stage_status']==dict.fromkeys(stages,'passed') and result['overall_status']=='installed_verified'
            and result['failure_stage'] is None and result['failure_category'] is None,'control status')
    require(evidence['measurement_tool_error'] is False and not evidence['network_denied_events']
            and evidence['layer_c_replay_verified'] is evidence['artifact_sha256_verified_before_install'] is True,
            'evidence')
    for row in rows:
        log=logs[row['stage']]
        require(log['execution_id']==row['execution_id'] and log['exit_code']==row['state']['ExitCode']==0
                and log['measurement_tool_error'] is False and row['state']['OOMKilled'] is False
                and row['result']['success'] is True and not row['result']['denied']
                and log['audit_status']==row['result']['audit'] and log['report_parse_status']==row['result']['report_status']
                and all(log[k]==row[k] for k in ('stdout','stderr')),'stage log')
    from dependency_chain import PINS
    manifest=result['dependency_manifest']
    require(dep==PINS and len(manifest)==len(PINS) and {d['filename']:d['sha256'] for d in manifest}==PINS
            and result['dependency_manifest']==[dict(d,kind='runtime') for d in rows[4]['result']['deps']],'dependency')


def validate_export(rows,cells,source):
    require(len(rows)==len(cells)==3 and len({r['python_version'] for r in rows})==3,'coverage')
    for row in rows:
        version=row['python_version']
        c=cells[version]
        require(row['target_id']==c['target_id'] and row['source_jsonl_sha256']==source
                and row['attempt_count']=='1' and row['image_digest']==c['pipeline']['image_digest']
                and row['platform_profile']=='linux-x86_64-glibc-container','export identity')
        require(row['measurement_tool_error']=='false' and row['network_denied_count']=='0'
                and all(row[k]=='success' for k in ('install','import_smoke_test','end_to_end_verified')),'export status')


def export(temp,out,images,stages,dep):
    from verify import verify
    release=temp/'release'
    verify(release)
    dest=out.parent/'joined-export'
    dest.mkdir()
    cells={}
    for v,image in images.items():
        c=json.loads((out/(v+'.json')).read_bytes())
        validate(c,stages,dep)
        require(c['key'][1]==v and c['image']==image and c['complete'] is c['cleanup'] is c['network_removed'] is True
                and c['proxy_removed'] is True and c['commit']==os.environ['GITHUB_SHA']
                and c['run_id']==os.environ['GITHUB_RUN_ID'] and len(c['reviews'])==9
                and all(x['measurement_validity']=='INCONCLUSIVE' for x in c['reviews']),'host status')
        cells[v]=c
    src=dest/'synthetic.jsonl'
    table=dest/'synthetic.csv'
    with src.open('xb') as f:
        for v in sorted(cells):
            f.write(json.dumps(cells[v]['pipeline'],sort_keys=True,allow_nan=False).encode()+b'\n')
        f.flush()
        os.fsync(f.fileno())
    source=sha(src.read_bytes())
    cmd=[sys.executable,'-I','-B',str(release/'package/scripts/export_stage2_results.py'),
         '--results-jsonl',str(src),'--output-csv',str(table)]
    subprocess.run(cmd,check=True,timeout=30)
    verify(release)
    require(sha(src.read_bytes())==source,'jsonl drift')
    with table.open(encoding='utf-8-sig',newline='') as f:
        validate_export(list(csv.DictReader(f,strict=True)),cells,source)
    from measurement_review import evaluate, PLATFORM
    indexed={(c['key'][0],v,PLATFORM):c for v,c in cells.items()}
    report=evaluate(indexed,src.read_bytes(),table.read_bytes(),proxy=True)
    with (dest/'measurement.json').open('x') as f:
        json.dump(report,f,sort_keys=True,allow_nan=False)
    with (dest/'status.json').open('x') as f:
        json.dump(dict(scope='synthetic',production_eligible=False,measurement_validity='INCONCLUSIVE',
                       raw=source,table=sha(table.read_bytes())),f)
