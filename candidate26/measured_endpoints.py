"""Candidate input check, not an authorization service.

Caller must independently authenticate the host review and CSV before use.
Never infer validity from installation or import status.
"""
import re
from outcome_guard import STAGES, PLATFORM, require, encode, sha


def verify_origin(rows, keys, index, trusted):
    """Expected pins come from the verifier, never the result archive."""
    from verify import IMAGES
    from runtime26 import fingerprint
    require(type(trusted) is dict and set(trusted)=={'commit','run_id','attempt','pairs'},
            'independent pins required')
    require(type(trusted['commit']) is str and re.fullmatch('[a-f0-9]{40}',trusted['commit'])
            and type(trusted['run_id']) is str and re.fullmatch('[1-9][0-9]*',trusted['run_id'])
            and trusted['attempt']=='1','run pins')
    pins=trusted['pairs']
    require(type(pins) is dict and set(pins)==set(keys),'pair inventory')
    seen=set()
    for key,row in zip(keys,rows,strict=True):
        host=index[key]
        require(all(host.get(k)==trusted[k] for k in ('commit','run_id','attempt')),
                'review origin')
        image=IMAGES[key[1]]
        require(host.get('fingerprint')==fingerprint and host.get('image')==image
                and row.get('image_digest')==image.split('@')[1],'environment identity')
        cell=host.get('cell_sha256')
        require(type(cell) is str and re.fullmatch('[a-f0-9]{64}',cell) and cell not in seen,
                'cell identity')
        seen.add(cell)
    for key,row in zip(keys,rows,strict=True):
        host=index[key]
        require(pins[key]==sha(encode([row,host])),'review pair digest')



# Same category set as audit25.run.results. Raw-stage and host verification
# remain mandatory upstream; an export and its digest alone cannot admit a cell.
CATEGORIES={'package_failure','compatibility_failure','dependency_resolution_failure',
            'build_failure','external_network_build_dependency','timeout',
            'artifact_unavailable','import_mapping_unavailable'}

def check_export(row,host):
    require(row.get('measurement_tool_error')=='false' and
            row.get('network_denied_count')=='0','measurement integrity')
    stage=row.get('failure_stage')
    category=row.get('failure_class')
    require(stage in ('',*STAGES[:8]) and category in ('',*CATEGORIES)
            and bool(stage)==bool(category) and 'failure_stage' in host and 'original_category' in host
            and host['failure_stage'] in ((stage,) if stage else (None,''))
            and host['original_category'] in ((category,) if category else (None,'')),
            'failure binding')
    rationale=row.get('failure_rationale')
    require(type(rationale) is str and (not stage or rationale.strip()),'failure evidence')
    stop=STAGES.index(stage) if stage else len(STAGES)
    require(row.get('overall_status')==('failed' if stage else 'installed_verified')
            and row.get('end_to_end_verified')==('failed' if stage else 'success')
            and row['install']==('success' if stop>=7 else 'failed'),'pipeline transition')
    build='success' if stop>6 else 'failed' if stop==6 else 'not_applicable'
    smoke='success' if stop>7 else 'failed' if stop==7 else 'not_applicable'
    if category=='import_mapping_unavailable' or 'not_applicable_pending_import_mapping' in rationale:
        require(stop==7,'mapping stage')
        smoke='not_applicable_pending_import_mapping'
    require(row.get('build')==host.get('build')==build and
            row.get('import_smoke_test')==host.get('import_smoke_test')==smoke,
            'build/import disagreement')


def validate(cohort, rows, reviews, versions, *, trusted=None):
    import stat_gate
    require(tuple(versions)==('3.11','3.12','3.13'),'versions')
    expected={(r['target_id'],v,PLATFORM) for r in cohort
              if r['usability_status'] in ('usable','yanked_release') for v in versions}
    require(len(expected)==1155,'endpoint matrix')
    _check_rows(rows,reviews,expected,trusted)
    stat_gate.validate_endpoints(cohort,rows,versions)


def _check_rows(rows,reviews,expected,trusted):
    keys=[(r['target_id'],r['python_version'],r['platform_profile']) for r in rows]
    require(len(keys)==len(expected) and set(keys)==expected,'endpoint matrix')
    index={tuple(r['key']):r for r in reviews}
    require(len(index)==len(reviews) and set(index)==expected,'review matrix')
    for key,row in zip(keys,rows,strict=True):
        host=index[key]
        require(host.get('measurement_validity')=='valid' and
                host.get('infrastructure_error') is False and
                host.get('production_eligible') is True and host.get('issues')==[],
                'endpoint validity')
        for field in ('measurement_validity','infrastructure_error'):
            if field in row:
                require(type(row[field]) is type(host[field]) and row[field]==host[field],
                        'endpoint validity')
        value=host.get('statistical_endpoint')
        require(type(value) is int and value in (0,1) and
                row['install']==host.get('install')==('success' if value else 'failed'),
                'endpoint disagreement')
        check_export(row,host)
    verify_origin(rows,keys,index,trusted)


def check_stages(record,host):
    """Compare the raw execution prefix to independently pinned stage reviews.

    This cannot certify a host observer. Missing or unresolved stage findings
    stop analysis even when the cell summary and every digest agree.
    """
    from diagnose import diagnose
    ev=record['evidence_manifest']
    require(ev.get('measurement_tool_error_reasons')==[] and
            ev.get('measurement_tool_error') is False,'tool evidence')
    require(ev.get('network_denied_events')==[],'denial inventory')
    logs=ev['stage_logs']
    stages=host.get('stages')
    failed=record['failure_stage']
    names=STAGES[:STAGES.index(failed)+1] if failed else STAGES
    require(type(stages) is list and len(stages)==len(names) and set(logs)==set(names),
            'stage inventory')
    for name,stage in zip(names,stages,strict=True):
        log=logs[name]
        observed=stage['host']
        require(stage.get('stage')==name and stage.get('log_sha256')==sha(encode(log,True))
                and stage.get('execution_id')==observed.get('execution_id')==log['execution_id'],
                'host stage binding')
        require(observed.get('measurement_validity')=='valid' and observed.get('signals')==[],
                'stage validity')
        require(all(type(log.get(k)) is str for k in ('stdout','stderr')),'stage stream')
        report='not_applicable'
        if name==STAGES[4]:
            report='ok' if log['exit_code']==0 else 'not_expected_on_nonzero_exit'
        require(log.get('report_parse_status')==report,'resolution evidence')
        audit='ok' if name in STAGES[4:6] else 'not_applicable'
        require(log.get('audit_status')==audit,'proxy evidence')
        finding=diagnose(dict(failure_stage=name,evidence_manifest=dict(stage_logs={name:log})))
        require('ENOSPC' not in finding['failure_causes'],'resource evidence')


def validate_full(parts, reviews, *, trusted):
    """Read-only six-shard intake. Caller authenticates pins and host reviews.

    No grant or production decision. Never accept a concatenated CSV in place
    of six raw JSONL/CSV pairs and their independently pinned host verdicts.
    """
    import stat_gate
    versions=('3.11','3.12','3.13')
    cohort=stat_gate.fixed_sample()
    eligible=sorted(r['target_id'] for r in cohort
                    if r['usability_status'] in ('usable','yanked_release'))
    plan={f'{v}-{i}': {(t,v,PLATFORM) for t in eligible[i::2]}
          for v in versions for i in range(2)}
    require(type(trusted) is dict and set(trusted)=={'commit','run_id','attempt','pairs','shards'},
            'independent full pins')
    require(type(parts) is dict and type(trusted['shards']) is dict
            and set(parts)==set(plan)==set(trusted['shards']),'six shards')
    rows,executions=_intake(parts,reviews,trusted,plan)
    validate(cohort,rows,reviews,versions,trusted={k:v for k,v in trusted.items() if k!='shards'})
    return {'shards':len(parts),'keys':len(rows),'execution_ids':len(executions)}


def _intake(parts,reviews,trusted,plan):
    import csv
    import io
    import json
    from outcome_guard import review, unique
    hosts={tuple(h['key']):h for h in reviews}
    require(len(reviews)==len(hosts)==sum(map(len,plan.values())) and set(hosts)==set.union(*plan.values()),'review matrix')
    executions=set()
    rows=[]
    for name,keys in plan.items():
        raw,export=parts[name]
        require(type(raw) is bytes and type(export) is bytes and
                trusted['shards'][name]==[sha(raw),sha(export)],'shard digests')
        records={}
        for line in raw.split(b'\n')[:-1]:
            record=json.loads(line.decode('utf8'),object_pairs_hook=unique)
            k=(record['target_id'],record['python_version'],PLATFORM)
            require(k in keys and k not in records,'shard allocation')
            host=hosts[k]
            require(host.get('shard')==name and host.get('record_sha256')==sha(encode(record)),
                    'host record binding')
            check_stages(record,host)
            for log in record['evidence_manifest']['stage_logs'].values():
                eid=log['execution_id']
                require(type(eid) is str and eid.strip()==eid and eid and eid not in executions,
                        'global execution identity')
                executions.add(eid)
            records[k]=record
        require(set(records)==keys,'shard coverage')
        review(raw,export,records)
        rows.extend(csv.DictReader(io.StringIO(export.decode('utf-8-sig'),newline=''),strict=True))
    return rows,executions


def validate_pilot(raw,export,targets,audit,reviews,*,trusted):
    """PG02–05 data checks only. No authorization and no population inference."""
    import datetime
    import json
    from pathlib import PurePosixPath
    import stat_gate
    from outcome_guard import unique
    require(type(trusted) is dict and set(trusted)=={'commit','run_id','attempt','pairs','shards','selection'}
            and type(trusted['shards']) is dict and set(trusted['shards'])=={'pilot'},'independent pilot pins')
    require(type(targets) is bytes and type(audit) is bytes and
            trusted['selection']==[sha(targets),sha(audit)],'selection receipt')
    # Frozen selector and independent reconstruction agree on both pins.
    # Preserve the full run-specific audit under the externally supplied digest.
    require(sha(targets)=='9be36f69a73104f255b93972b08867571633e480ab11e5d55e22b89c5ad17389',
            'pilot targets')
    doc=json.loads(audit.decode('utf-8'),object_pairs_hook=unique)
    stamp=datetime.datetime.fromisoformat(doc.pop('created_utc'))
    require(stamp.utcoffset()==datetime.timedelta(0) and doc.pop('input_csv')=='data/p2_target_results.csv'
            and PurePosixPath(doc.pop('output_pilot_csv')).name=='stage2_1_pilot_targets.csv'
            and doc.pop('non_claim')=='12-target engineering pilot only; must NOT be used for population inference.',
            'pilot selection context')
    require(sha(encode(doc,True))=='d207a98ed43372133bf79841a8dcf568af284a4308b57ed1f324bb9a423fe9dd',
            'pilot selection audit')
    original={r['target_id']:r for r in stat_gate.fixed_sample()}
    picked={r['target_id']:r for r in doc['selected_targets']}
    require(len(doc['selected_targets'])==len(picked)==12 and
            all(original[t]['usability_status']=='usable' for t in picked),'pilot selection')
    expected={(t,v,PLATFORM) for t in picked for v in ('3.11','3.12','3.13')}
    rows,executions=_intake({'pilot':(raw,export)},reviews,trusted,{'pilot':expected})
    _check_rows(rows,reviews,expected,{k:trusted[k] for k in ('commit','run_id','attempt','pairs')})
    for row in rows:
        t=row['target_id']
        require(all(row[k]==original[t][k] for k in ('canonical_name','canonical_version','design_weight'))
                and all(row[k]==picked[t][k] for k in ('sampling_cell','size_tier')),'pilot design')
    return dict(keys=len(rows),targets=len(picked),execution_ids=len(executions),
                results_sha256=sha(raw),selection_audit_sha256=sha(audit),launch_authorized=False)
