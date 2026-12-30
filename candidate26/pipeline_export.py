"""Pipeline evidence for the internal synthetic dependency control only."""
import base64
import csv
import hashlib
import json
import os
import subprocess
import sys
from stage_review import require

def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def verify_resolution(cell):
    """Only for the joined consumer -> bridge -> fixture synthetic control."""
    from dependency_chain import TARGET, resolution
    from report_guard import LIMIT, decode
    from stage_review import digest
    rows=cell['records']
    require([i for i,r in enumerate(rows) if any(k.startswith('report') for k in r)]==[4],
            'report placement')
    r=rows[4]
    fields={'report','report_b64','report_directory','report_sha256'}
    require(r['stage']=='dependency_resolution' and {k for k in r if k.startswith('report')}==fields,
            'report inventory')
    directory=r['report_directory']
    require(type(directory) is list and len(directory)==2 and
            all(type(i) is int and i>0 for i in directory),'report directory')
    target=dict(target_id=cell['target_id'],canonical_name='consumer',canonical_version='1',
                artifact_filename='consumer-1-py3-none-any.whl',artifact_sha256=TARGET)
    require(cell['target']==target,'control target')
    raw=base64.b64decode(r['report_b64'],validate=True)
    require(0<len(raw)<LIMIT and sha(raw)==r['report_sha256'],'report digest')
    doc=decode(raw,target,cell['key'][1])
    require(digest(doc)==digest(r['report']),'parser disagreement')
    resolution(doc,r['result']['deps'],cell['proxy_ip'])


def verify_stage_result(row,log):
    # This closed synthetic control requires success, unlike research observations.
    import re
    result=row['result']
    uid=row['execution_id']
    require(isinstance(uid,str) and re.fullmatch('[a-f0-9]{32}',uid)
            and log['execution_id']==uid==result['execution_id'],'execution binding')
    require(all(type(code) is int and code==0 for code in
                (log['exit_code'],row['state']['ExitCode'],result['exit_code'])),'exit binding')
    require(result['denied']==[],'denial evidence')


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
    verify_resolution(cell)
    for row in rows:
        require(all(row.get(k,False) is False for k in
                    ('measurement_tool_error','audit_integrity_error','monitor_error')), 'measurement failure')
        log=logs[row['stage']]
        verify_stage_result(row,log)
        require(log['measurement_tool_error'] is False and row['state']['OOMKilled'] is False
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


def verify_admission(row):
    """Repeat both live checks against the recorded surviving parent."""
    from parent_watch import review_recorded
    recovery = review_recorded(row)
    from admission26 import check_limits
    from scope_binding import Scope
    Scope('systemd',row['parent_watch']['parent']).check_joined(row)
    parent = row['parent_start']['counters']
    require(type(parent) is dict, 'missing parent counters')
    check_limits(row['admission_metrics'], parent)
    check_limits(row['before_release']['sample']['metrics'], parent)
    return recovery


def verify_host_reviews(cell):
    from stage_review import review_stage, digest
    derived=[review_stage(r,cell['cleanup']) for r in cell['records']]
    require(len(derived)==9 and all(r['measurement_validity']=='INCONCLUSIVE' for r in derived),
            'invalid host evidence')
    require(digest(derived)==digest(cell['reviews']),'stale host reviews')


def verify_journal(cell):
    import request_window
    rows=cell['records'][4:6]
    require([r['stage'] for r in rows]==['dependency_resolution','dependency_acquisition'],'journal stages')
    files=cell['audit_final']
    names={'executions/'+r['execution_id']+'.jsonl' for r in rows}
    require(len(names)==2 and set(files)==names|{'request_windows.jsonl'}
            and files==cell['audit_raw'],'audit inventory')
    journal=base64.b64decode(files['request_windows.jsonl'],validate=True)
    lines=journal.splitlines(keepends=True)
    total=0
    for i,row in enumerate(rows):
        total+=2*len(row['events'])
        prefix=b''.join(lines[:total])
        request_window.review(prefix,rows[:i+1])
        require(sha(prefix)==row['window_prefix_sha256'],'journal prefix')
    require(total==len(lines),'late request')


def verify_transfers(out,cell):
    """Rebuild the closed fixture inventory from pinned sources before export."""
    import re
    import dependency_chain as chain
    verify_journal(cell)
    uid=cell['cell_id']
    require(re.fullmatch('[a-f0-9]{32}',uid) and cell['target_id']=='synthetic-'+uid,'transfer cell')
    folder=out/uid
    sources=chain.sources()
    require(not folder.is_symlink() and folder.is_dir() and
            {p.name for p in folder.iterdir()}=={str(i) for i in range(len(sources))},'transfer inventory')
    expected={}
    for stage,row in zip(('dependency_resolution','dependency_acquisition'),cell['records'][4:6]):
        require(row['stage']==stage and row['python_version']==cell['key'][1] and
                all(row[k]==cell[k] for k in ('target_id','run_id','attempt','commit','image','proxy_id')),
                'transfer execution')
        raw=cell['audit_final']['executions/'+row['execution_id']+'.jsonl']
        require(raw==row['event_log_b64'],'transfer log')
        events=chain.events(base64.b64decode(raw,validate=True),row)
        require(events==row['events'],'transfer events')
        for i,event in enumerate(events):
            group,name,pin=sources[event['url']]
            key=group+'/'+name
            size=event['bytes']
            require(size<65536,'fixture size')
            entry=dict(member=str(i),sha256=pin,bytes=size)
            require(expected.setdefault(key,entry)==entry,'transfer length')
    chain.event_coverage([row['events'] for row in cell['records'][4:6]])
    require(cell.get('transfer_archive')==expected,'transfer manifest')
    with open(os.devnull,'wb') as sink:
        for item in expected.values():
            size=item['bytes']
            require(chain.stream_cache(folder/item['member'],item['sha256'],size,sink)==size,
                    'transfer size')
    return {item['member']:item['sha256'] for item in expected.values()}


def export(temp,out,images,stages,dep):
    from verify import verify
    release=temp/'release'
    verify(release)
    dest=out.parent/'joined-export'
    dest.mkdir()
    cells={}
    for v,image in images.items():
        from report_guard import unique
        c=json.loads((out/(v+'.json')).read_bytes(),object_pairs_hook=unique)
        validate(c,stages,dep)
        import offline_snapshot
        offline_snapshot.review(c["records"],stages,dep,c["loop"])
        require(c['key'][1]==v and c['image']==image and c['complete'] is c['cleanup'] is c['network_removed'] is True
                and c['proxy_removed'] is True and c['commit']==os.environ['GITHUB_SHA']
                and c['run_id']==os.environ['GITHUB_RUN_ID'] and len(c['reviews'])==9
                and all(x['measurement_validity']=='INCONCLUSIVE' for x in c['reviews']),'host status')
        from scope_binding import verify_cell_host
        verify_cell_host(c)
        for row in c["records"]:
            verify_admission(row)
        verify_host_reviews(c)
        from host_intervals import review_sequence
        review_sequence(c["records"])
        require(c['attempt']==os.environ['GITHUB_RUN_ATTEMPT'],'attempt')
        verify_transfers(out,c)
        cells[v]=c
    require(len({c['cell_id'] for c in cells.values()})==len(images),'duplicate transfer cell')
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
