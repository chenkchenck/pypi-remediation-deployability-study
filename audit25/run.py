"""One candidate dispatch. The Actions needs graph is the source of parent hashes."""
from verify import *
import stat_gate, hashlib
import os, subprocess as sp, time, shutil, sys, re
from datetime import datetime, timezone

env=os.environ
temp=Path(env.get('RUNNER_TEMP','/tmp'))
release=temp/'release'
pkg=release/'package'
out=temp/'evidence'
parents=temp/'parents'
job=env.get('GITHUB_JOB')
versions=dict(zip(('full311','full312','full313'),VERSIONS))
policy='stage2-v0225-gate-v1.0'
pilot_csv='stage2_1_pilot_targets.csv'
audit='stage2_1_pilot_audit.json'
raw='stage2_results_shard0.jsonl'
csvname='stage2_results.csv'
credential='full_release_authorization.json'
pg='pilot_gate_report.json'
start=time.time()

def command(*args):
    return sp.check_output(args,text=True).strip()

def identity(name):
    commit=command('git','rev-parse','HEAD')
    check(commit==env['GITHUB_SHA']==env['WORKFLOW_SHA'],'commit')
    check(env['GITHUB_RUN_ATTEMPT']=='1','new dispatch required')
    repo='chenkchenck/pypi-remediation-deployability-study'
    branch='stage2-v0225-package-boundary-remediation'
    check(env['GITHUB_REPOSITORY']==repo and env['GITHUB_REF']==f'refs/heads/{branch}'
          and env['GITHUB_WORKFLOW_REF']==f'{repo}/{WF}@refs/heads/{branch}','workflow ref')
    return dict(repository=repo,branch=branch,workflow_commit_sha=commit,workflow_sha=commit,
        workflow_blob_sha=command('git','rev-parse','HEAD:'+WF),workflow_ref=env['GITHUB_WORKFLOW_REF'],
        run_id=env['GITHUB_RUN_ID'],run_attempt=env['GITHUB_RUN_ATTEMPT'],job_identity=name,
        archive_file=ARCHIVE.name,archive_sha256=SHA,release_version='0.2.24',inventory_sha256=verify(release),
        verifier_sha256=digest(DIR/'verify.py'),input_data_sha256=digest(ROOT/P2),
        experiment_config_sha256=sha(encode([digest(ROOT/WF),digest(DIR/'run.py'),policy,PLATFORM,VERSIONS,True])),
        image_manifest_sha256=digest(DIR/'images.json'),dependency_manifest_sha256=digest(DIR/'constraints.txt'))

def files(d):
    return {str(p.relative_to(d)):digest(p) for p in d.rglob('*') if p.is_file() and p!=d/'provenance.json'}

def verify_parent(name):
    d=parents/name
    info=json.loads(env['NEEDS'])[name]
    check(info['result']=='success' and info['outputs']['artifact_id'].isdigit(),'parent job')
    p=d/'provenance.json'
    check(digest(p)==info['outputs']['seal'],'parent seal '+name)
    compare(read(p),dict(**identity(name),files=files(d),complete=True))

def execute(*args):
    verify(release)
    sp.run(['python','-B',*args],cwd=pkg,check=True)
    verify(release)

def suite(root,count,label):
    log=out/(label+'.log')
    with log.open('w') as f:
        sp.run(['python','-B','-m','unittest','discover','-s','tests','-v'],cwd=root,
            env={**env,'PYTHONPATH':str(root/'src')},stdout=f,stderr=sp.STDOUT,check=True)
    check(re.search(r'Ran (\d+) tests',log.read_text())[1]==str(count) and log.read_text().strip().endswith('OK'),'suite '+label)

def ci():
    sp.run(['sha256sum','-c','SHA256SUMS.txt'],cwd=pkg,check=True)
    sp.run(['python','-X','pycache_prefix='+str(temp/'compiled'),'-m','compileall','-q','src','scripts','tests'],cwd=pkg,check=True)
    verify(release)
    suite(pkg,191,'release')
    verify(release)
    suite(ROOT,108,'repository')
    sp.run(['python','-B','audit25/negative.py',out/'negative'],check=True)
    sp.run(['python','-B','audit25/regression.py'],check=True)

def pull(v):
    ref=IMAGES[v]
    sp.run(['docker','pull','--platform','linux/amd64',ref],check=True)
    item,=json.loads(command('docker','image','inspect',ref))
    write(out/f'image-{v}.json',item)
    check(item['Os']=='linux' and item['Architecture']=='amd64' and ref in item['RepoDigests'],'image platform')
    check(command('docker','run','--rm','--network=none',ref,'python','-c',
        'import sys;print("%d.%d"%sys.version_info[:2])')==v,'python version')

def network_ok(p):
    compare(read(p),dict(overall_status='COMPLETE_PASS',core_passed=True,all_passed=True,exit_code=0))

def network():
    errors=[]
    (out/'routes.txt').write_text(command('ip','route','show','table','all'))
    for v in VERSIONS:
        try:
            pull(v)
            p=out/f'network-{v}.json'
            execute('scripts/verify_layer_b_network_isolation.py','--image',IMAGES[v],'--output',p)
            network_ok(p)
        except (sp.CalledProcessError,ValueError) as e:
            errors.append(str(e))
    check(not errors,str(errors))

def not_found():
    p=out/'audit.csv'
    execute('scripts/audit_not_found.py','--results',P2,'--output-csv',p,'--cache-dir',out/'cache','--force-refresh')
    original={r['target_id']:r for r in rows(ROOT/P2) if r['usability_status']=='not_found'}
    results=rows(p)
    check(Counter(r['target_id'] for r in results)==Counter(original.keys()),'audit coverage')
    records=[]
    seen=set()
    for r in results:
        name=r['canonical_name']
        compare(r,{k:original[r['target_id']][k] for k in ('canonical_name','canonical_version')})
        cache=out/'cache'/(sha(name.lower().encode())+'.response.json')
        stamp=read(cache)['fetched_utc'] if cache.exists() else None
        records.append(dict(**r,cache_hit=name in seen,fetched_utc=stamp,input_data_sha256=digest(ROOT/P2)))
        seen.add(name)
    write(out/'records.json',records)
    for r in records:
        if r['project_http_status']=='200':
            payload=read(out/'cache'/(sha(r['canonical_name'].lower().encode())+'.response.json'))
            check(isinstance(payload['data']['releases'],dict),'invalid response')
    check(all(r['fetched_utc'] and r['project_http_status'] in ('200','404')
        and r['exact_match_in_releases']=='false' for r in records),'query error or cohort review required')

def plan(d):
    execute('scripts/prepare_stage2.py','--results',P2,'--output',d,'--include-yanked-exact-pin')
    cohort=rows(d/'stage2_cohort.csv')
    original=rows(ROOT/P2)
    stat_gate.validate_cohort(cohort,original)
    for r,o in zip(cohort,original):
        compare(r,o)
    expected={(r['target_id'],v,PLATFORM) for r in original if r['usability_status'] in ('usable','yanked_release') for v in VERSIONS}
    keys(rows(d/'stage2_environment_plan.csv'),expected)
    return expected

def selection(d):
    execute('scripts/select_stage2_pilot.py','--results',P2,'--output',d)
    ids=[r['target_id'] for r in rows(d/pilot_csv)]
    check(len(ids)==len(set(ids))==12 and ids==[r['target_id'] for r in read(d/audit)['selected_targets']],'selection')
    return {(t,v,PLATFORM) for t in ids for v in VERSIONS}

def results(d,expected):
    records=rows(d/raw)
    exported=rows(d/csvname)
    keys(records,expected)
    keys(exported,expected)
    network_ok(d/'network_isolation_preflight_shard0.json')
    check(read(d/'layer_a_manifest_shard0.json'),'layer A manifest')
    source_hash=digest(d/raw)
    durations={}
    categories={'package_failure','compatibility_failure','dependency_resolution_failure','build_failure',
        'external_network_build_dependency','timeout','artifact_unavailable','import_mapping_unavailable'}
    for r in records:
        image(r)
        ev=r['evidence_manifest']
        check(r['sandbox_backend']=='ephemeral_vm_docker' and ev['stage_logs'] and not ev.get('measurement_tool_error')
              and not ev.get('network_denied_events'),'execution evidence')
        check(r['overall_status']=='installed_verified' or (r['failure_category'] in categories and r['failure_rationale']),f"classification {r['target_id']} {r['python_version']} {r.get('failure_stage')} {r.get('failure_category')}")
        for stage,status in r['stage_status'].items():
            if status in ('passed','failed') and stage!='evidence_archival':
                log=ev['stage_logs'][stage]
                check('exit_code' in log and not log.get('measurement_tool_error'),'stage evidence')
        elapsed=(datetime.fromisoformat(r['end_time'])-datetime.fromisoformat(r['start_time'])).total_seconds()
        check(elapsed>=0,'time')
        durations[r['target_id']+'/'+r['python_version']]=elapsed
    for r in exported:
        image(r)
        check(r['source_jsonl_sha256']==source_hash and r['attempt_count']=='1','raw binding')
        check(r['install'] in ('success','failed'),'infra')
    execute('scripts/validate_stage2_results.py','--results',d/csvname)
    return durations

def experiment(v=None):
    expected=plan(out)
    args=['--mode','full','--include-yanked-exact-pin','--targets-csv',out/'stage2_cohort.csv']
    if v:
        expected={k for k in expected if k[1]==v}
    else:
        expected=selection(out)
        args=['--mode','pilot','--targets-csv',out/pilot_csv,'--pilot-audit-json',out/audit]
    for py in ([v] if v else VERSIONS):
        pull(py)
    execute('scripts/run_stage2_host.py',*args,'--image-digests',DIR/'images.json','--pythons',v or ','.join(VERSIONS),
            '--sandbox-backend','ephemeral_vm_docker','--work-dir',out)
    keys(rows(out/raw),expected)
    execute('scripts/export_stage2_results.py','--results-jsonl',out/raw,'--output-csv',out/csvname,'--platform-profile',PLATFORM)
    durations=results(out,expected)
    write(out/'times.json',dict(cells=durations,total=time.time()-start))

def merged():
    expected=plan(out)
    inputs=[]
    for name,v in versions.items():
        d=parents/name
        results(d,{k for k in expected if k[1]==v})
        inputs.append(d/csvname)
    merged=out/'merged.csv'
    execute('scripts/merge_stage2_matrix.py','--inputs',*inputs,'--output',merged,
        '--expected-python-versions',','.join(VERSIONS),'--expected-targets-csv',out/'stage2_environment_plan.csv')
    keys(rows(merged),expected)
    yanked={r['target_id'] for r in rows(ROOT/P2) if r['usability_status']=='yanked_release'}
    sensitivity=[r for r in rows(merged) if r['target_id'] in yanked]
    check(len(sensitivity)==6,'sensitivity')
    write(out/'exact_pin.json',sensitivity)
    stat_gate.validate_endpoints(rows(out/'stage2_cohort.csv'),rows(merged),VERSIONS)
    execute('scripts/analyze_stage2.py','--cohort',out/'stage2_cohort.csv','--results',merged,
            '--output',out/'analysis.json','--infra-policy','fail')
    analysis=read(out/'analysis.json')
    check(len(analysis['environment_estimates'])==3 and analysis['infra_policy']=='fail','analysis')

def report():
    d=parents/'pilot'
    network_dir=parents/'network_isolation_test'
    for v in VERSIONS:
        network_ok(network_dir/f'network-{v}.json')
    planned=plan(temp/'plan')
    selected=selection(temp/'selection')
    check(digest(d/'stage2_environment_plan.csv')==digest(temp/'plan/stage2_environment_plan.csv'),'pilot plan')
    check(selected<=planned and digest(temp/'selection'/pilot_csv)==digest(d/pilot_csv),'pilot reproducibility')
    durations=results(d,selected)
    times=read(d/'times.json')
    check(times['cells']==durations,'timing evidence')
    estimate=times['total']*385/36
    evidence=files(d)
    observations=[identity('pilot'),{pilot_csv:digest(d/pilot_csv),audit:digest(d/audit)},len(selected),
        Counter(r['install'] for r in rows(d/csvname)),Counter(r['failure_class'] for r in rows(d/csvname)),
        files(network_dir),IMAGES,digest(d/'stage2_environment_plan.csv'),read(d/'provenance.json')['parents'],
        Counter(r['usability_status'] for r in rows(ROOT/P2)),dict(**times,estimated_seconds_per_shard=estimate),
        dict(policy=policy,evidence=evidence)]
    gates={f'PG{i:02}':dict(status='PASS',observed=x,evidence_sha256=sha(encode(evidence)))
           for i,x in enumerate(observations,1)}
    issues=[]
    if estimate>=360*60:
        gates['PG11']['status']='INCONCLUSIVE'
        issues.append('projected runtime outside job budget')
    return dict(gates=gates,decision='NO_GO' if issues else 'GO',policy=policy,unresolved=issues,
        limitations=['Hosted runner and live PyPI vary','Linear budget estimate','No absolute gateway isolation claim'])

def binding(g):
    ident=identity('pilot')
    run=ident['run_id']
    return dict(**ident,schema_version='1.0',policy_version=policy,framework_version='0.2.24',
        authorization_type='user_preauthorized_automatic',decision='GO',scope='candidate_full_experiment',
        python_versions=list(VERSIONS),platform='linux/amd64',ci_run_id=run,network_run_id=run,
        not_found_run_id=run,pilot_run_id=run,pilot_run_attempt='1',full_run_id=run,
        pilot_artifact_id=json.loads(env['NEEDS'])['pilot']['outputs']['artifact_id'],
        pilot_gate_report_sha256=digest(g/pg),pilot_results_sha256=digest(parents/'pilot'/raw),
        pilot_expected_keys=36,pilot_observed_keys=36,pilot_missing_keys=0,pilot_duplicate_keys=0,
        pilot_extra_keys=0,unresolved_infrastructure_errors=0,include_yanked_exact_pin=True,
        full_standard_expected_keys=1149,full_yanked_expected_keys=6,full_total_expected_keys=1155,
        negative_tests_passed=16,pilot_gates_passed=12,authorization_id=sha(encode(ident)),
        merge_main_authorized=False,publication_authorized=False)

def utc(t):
    return datetime.fromtimestamp(t,timezone.utc).isoformat()

def gate():
    result=report()
    write(out/pg,result)
    check(result['decision']=='GO','pilot gates')
    t=int(time.time())
    write(out/credential,dict(**binding(out),issued_at=t,expires_at=t+86400,
        issued_at_utc=utc(t),expires_at_utc=utc(t+86400)))

def full():
    g=parents/'pilot_gate'
    check((g/credential).is_file(),'missing authorization')
    record=read(g/credential)
    check(read(g/pg)==report() and read(g/pg)['decision']=='GO','pilot revalidation')
    authorize(record,binding(g),time.time(),env['REVOKED']!='')
    write(out/'consumption.json',dict(authorization_id=record['authorization_id'],run=env['GITHUB_RUN_ID'],
          shard=job,attempt=env['GITHUB_RUN_ATTEMPT'],consumed_at=utc(time.time())))
    experiment(versions[job])

def preserve(evidence,workspace):
    # Keep downloaded software out of the archive even on failed jobs. Never follow links.
    for name in ('site_mounts','layer_a_cache','layer_b_proxy_cache'):
        root=evidence/name
        if not root.exists():
            continue
        moved=workspace/name
        root.rename(moved)
        check(not moved.is_symlink() and moved.is_dir(),'unexpected cache type')
        manifest={}
        for path in moved.rglob('*'):
            key=str(path.relative_to(moved))
            if path.is_symlink():
                manifest[key]={'symlink':os.readlink(path)}
            elif path.is_file():
                with path.open('rb') as f:
                    manifest[key]=hashlib.file_digest(f,'sha256').hexdigest()
        write(evidence/(name+'.json'),manifest)
    if (evidence/raw).is_file():
        records=rows(evidence/raw)
        summary=dict(records=len(records),categories=Counter(r.get('failure_category') or 'none' for r in records))
        write(evidence/'diagnostic.json',summary)
        print('Result diagnostics',summary)

def main():
    if sys.argv[1]=='prepare':
        out.mkdir()
        write(out/'provenance.json',dict(complete=False,job=job))
        extract(release)
        identity(job)
        return
    info=identity(job)
    dependencies=json.loads(env['NEEDS'])
    for name in dependencies:
        verify_parent(name)
    for p in (DIR/'constraints.txt',DIR/'images.json',release/'inventory.json'):
        shutil.copy(p,out)
    write(out/'runtime.json',dict(runner=env['ImageOS'],version=env['ImageVersion'],
        os=Path('/etc/os-release').read_text(),python=sys.version,pip=command('python','-m','pip','--version'),
        packages=command('python','-m','pip','freeze','--all'),docker=command('docker','version'),
        docker_info=command('docker','info'),disk=command('df','-h'),memory=command('free','-h')))
    write(out/'provenance.json',dict(**info,parents=dependencies,complete=False))
    actions=dict(ci_gate=ci,network_isolation_test=network,not_found_audit=not_found,pilot=experiment,
                 pilot_gate=gate,full_analysis=merged,**{k:full for k in versions})
    try:
        actions[job]()
    finally:
        preserve(out,temp)
        write(out/'provenance.json',dict(**info,parents=dependencies,complete=False,files=files(out)))
    verify(release)
    write(out/'resources.json',dict(disk=command('df','-h'),memory=command('free','-h'),docker=command('docker','info')))
    p=out/'provenance.json'
    write(p,dict(**info,parents=dependencies,complete=True,files=files(out)))
    with open(env['GITHUB_OUTPUT'],'a') as f:
        print('seal='+digest(p),file=f)

if __name__=='__main__':
    main()
