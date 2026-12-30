"""Read-only crosswalk from host-verified pipeline records to frozen exports.

The caller supplies an independently reviewed key -> record mapping. This
checks export fidelity only; it cannot verify its own input or authorize use.
"""
import csv
import hashlib
import io
import json

STAGES = ('metadata_verification','artifact_acquisition','artifact_integrity_verification',
          'compatibility_inspection','dependency_resolution','dependency_acquisition',
          'build_and_installation','import_smoke_test','evidence_archival')
PLATFORM = 'linux-x86_64-glibc-container'


def require(value,reason):
    if not value:
        raise ValueError(reason)


def sha(raw):
    return hashlib.sha256(raw).hexdigest()


def encode(obj,ascii_only=False):
    return json.dumps(obj,sort_keys=True,separators=(',',':'),ensure_ascii=ascii_only,allow_nan=False).encode()


def unique(items):
    result=dict(items)
    require(len(result)==len(items),'duplicate JSON field')
    return result


def check_platform(record):
    # Frozen exports supply the profile; verify raw coordinates independently.
    # Missing OS or architecture must never inherit the expected values.
    require(record.get('os')=='linux' and record.get('architecture')=='amd64'
            and record.get('sandbox_backend')=='ephemeral_vm_docker'
            and record.get('platform_profile',PLATFORM)==PLATFORM,'platform binding')


def preflight(source,expected):
    require(expected and source and source.endswith(b'\n'),'empty or unterminated JSONL')
    seen=set()
    for line in source[:-1].split(b'\n'):
        require(line.strip(),'blank record')
        raw=json.loads(line.decode('utf-8'),object_pairs_hook=unique)
        check_platform(raw)
        key=(raw['target_id'],raw['python_version'],PLATFORM)
        require(key in expected,'unexpected key')
        require(key not in seen,'duplicate key')
        require(encode(raw)==encode(expected[key]),'host record mismatch')
        seen.add(key)
    require(seen==set(expected),'missing key')


def projection(r,source_hash):
    check_platform(r)
    status=r['stage_status']
    ev=r['evidence_manifest']
    logs=ev['stage_logs']
    failed=r['failure_stage']
    category=r['failure_category']
    stop=STAGES.index(failed) if failed else len(STAGES)
    require(set(logs)==set(STAGES[:stop+1]),'execution prefix')
    require(failed!='evidence_archival','archive failure')
    require(status=={s:('failed' if s==failed else 'passed' if i<stop or i==8 else 'not_applicable')
                     for i,s in enumerate(STAGES)},'transition')
    require(r['overall_status']==('failed' if failed else 'installed_verified') and
            bool(category)==bool(failed),'terminal status')
    tool=ev['measurement_tool_error']
    require(type(tool) is bool and tool is (category=='measurement_tool_error')
            and all(logs[s]['measurement_tool_error'] is (tool and s==failed) for s in logs),'tool integrity')
    require(all(type(log['exit_code']) is int and (log['exit_code']==0 or s==failed)
                for s,log in logs.items()),'exit conflict')
    if failed and logs[failed]['exit_code']==0:
        require(tool or category in {'infrastructure_error','cache_incomplete'},'unexplained zero exit')
    require(len({log['execution_id'] for log in logs.values()})==len(logs)
            and all(log['execution_id'] for log in logs.values()),'execution identity')
    incomplete=tool or category=='infrastructure_error'
    # This is the frozen pipeline endpoint. Preserve the observed build stage
    # separately, including cells that failed before pip install was reached.
    stage=['success' if status[s]=='passed' else status[s] for s in STAGES]
    install='not_started' if incomplete else 'success' if stop>=7 else 'failed'
    smoke=stage[7]
    if category=='import_mapping_unavailable' or 'not_applicable_pending_import_mapping' in (r['failure_rationale'] or ''):
        smoke='not_applicable_pending_import_mapping'
    fields=('target_id canonical_name canonical_version design_weight sampling_cell size_tier python_version '
            'artifact_filename artifact_sha256 image_digest sandbox_backend start_time end_time overall_status').split()
    row={k:str(r[k]) for k in fields}
    row.update(platform_profile=PLATFORM,metadata_status=stage[0],
               target_artifact_fetch='success' if stop>=3 else 'failed',
               dependency_resolution=stage[4],dependency_download=stage[5],build=stage[6],
               install=install,import_smoke_test=smoke,
               end_to_end_verified='not_started' if incomplete else 'failed' if failed else 'success',
               failure_class=category or '',failure_stage=failed or '',failure_rationale=r['failure_rationale'] or '',
               measurement_tool_error=str(tool).lower(),network_denied_count=str(len(ev['network_denied_events'])),
               dynamic_build_dependencies_status=ev['dynamic_build_dependencies_status'],
               dependency_manifest_sha256=sha(encode(r['dependency_manifest'],True)),
               source_jsonl_sha256=source_hash,attempt_count='1',attempt_history_sha256=sha(encode([r])))
    return row


def review(source,table,expected):
    preflight(source,expected)
    require(table.endswith(b'\n'),'unterminated CSV')
    reader=csv.reader(io.StringIO(table.decode('utf-8-sig'),newline=''),strict=True)
    columns=next(reader)
    require(len(columns)==len(set(columns))==33,'CSV fields')
    source_hash=sha(source)
    seen=set()
    ids=set()
    results=[]
    for values in reader:
        require(len(values)==len(columns),'CSV width')
        row=dict(zip(columns,values))
        k=tuple(row[field] for field in ('target_id','python_version','platform_profile'))
        require(k in expected and k not in seen,'CSV keys')
        seen.add(k)
        record=expected[k]
        want=projection(record,source_hash)
        require(set(columns)==set(want),'CSV schema')
        for name,value in want.items():
            require(row[name]==value,'CSV mismatch '+name)
        logs=record['evidence_manifest']['stage_logs']
        for log in logs.values():
            require(log['execution_id'] not in ids,'cross-cell execution reuse')
            ids.add(log['execution_id'])
        results.append(dict(key=k,observed_build=record['stage_status'][STAGES[6]],
                            exported_install=row['install'],exported_import=row['import_smoke_test'],
                            exported_complete=row['end_to_end_verified'],category=row['failure_class'],
                            executed_archive=STAGES[8] in logs,framework_archive=record['stage_status'][STAGES[8]],
                            measurement_validity='invalid' if row['failure_class'] in ('measurement_tool_error','infrastructure_error') else 'INCONCLUSIVE',
                            production_eligible=False,statistical_endpoint=None))
    require(seen==set(expected),'missing CSV key')
    return dict(scope='export fidelity only',source_sha256=source_hash,csv_sha256=sha(table),
                production_eligible=False,observations=results)
