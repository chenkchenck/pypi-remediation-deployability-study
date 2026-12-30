"""Diagnostic replay of one authenticated synthetic cold run. No Docker or approval."""
import base64, hashlib, json, os, subprocess, sys, tempfile
from pathlib import Path
import cold_archive as archive
import cold_target
from rehearsal import extract,verify,IMAGES,stages
from measurement_review import evaluate, PLATFORM
from request_window import canonical,require

# Separate from the downloaded evidence. New runs require new reviewed bindings.
RUN=52291457806
ART=18046554274
COMMIT='f8d2d53bfd809a96e77505b39dbdf27e87a4e0e8'
PIN='71a4b66bc8e2ab09aa8b3221bb99b827cc3bcd07b8e27ce3d36b1d7c24573d01'


def reconstruct(cell):
    from stage2_framework.pipeline import run_target_in_environment
    from stage2_framework.sandbox_runner import SandboxConfig,SandboxStepResult
    rows=cell['records']
    require(len(rows)==10 and rows[6]['stage']=='offline_byte_probe' and
            cell['synthetic'] is True and cell['production_eligible'] is False and
            cell['measurement_validity']=='INCONCLUSIVE','synthetic diagnostic only')
    ordered=rows[:6]+rows[7:]
    require([r['stage'] for r in ordered]==stages,'stage order')
    version=cell['key'][1]
    require(cell['image']==IMAGES[version] and cell['commit']==COMMIT and
            cell['run_id']==str(RUN) and cell['attempt']=='1','cold identity')
    config=SandboxConfig('ephemeral_vm_docker',cell['image'].split('@')[1],version,
        memory_mb=4096,proxy_url='http://'+cell['proxy_ip']+':18080/simple/',
        internal_network_name='fixture26-'+cell['cell_id'])
    target=dict(cold_target.identity(),target_id=cell['target_id'],artifact_group='wheel',design_weight=1)
    seen=[]
    class Observations:
        def run_stage(self,stage,target,cfg,offline_mode=False):
            r=ordered[len(seen)]
            state=r['state']
            require(stage==r['stage'] and cfg is config and target['target_id']==r['target_id']
                    and offline_mode is (stage in stages[6:]),'replay transition')
            require(state['ExitCode']==0 and state['OOMKilled'] is False and
                    not r.get('timeout') and not r.get('measurement_tool_error'),'unexpected stage failure')
            seen.append(stage)
            online=stage in stages[4:6]
            if online:
                raw=base64.b64decode(cell['evidence']['audit/executions/'+r['execution_id']+'.jsonl'],validate=True)
                events=[archive.decode(line) for line in raw.splitlines()]
                require(events and all(e['action'] in ('fetched_and_cached','cache_hit') and
                        e['execution_id']==r['execution_id'] and e['stage']==stage for e in events),'proxy evidence')
            resolution=stage==stages[4]
            if resolution:
                require(r['frozen_dependencies']==cell['review']['selected'] and
                        cell['offline_handoff']['report_sha256']==r['report_sha256'],'report evidence')
            return SandboxStepResult(success=True,exit_code=state['ExitCode'],execution_id=r['execution_id'],
                stdout=r['stdout'],stderr=r['stderr'],oom_killed=state['OOMKilled'],
                audit_status='ok' if online else 'not_applicable',
                report_parse_status='ok' if resolution else 'not_applicable',
                resolved_dependencies=r['frozen_dependencies'] if resolution else [])
    result=run_target_in_environment(target,config,Observations(),target['artifact_filename'],
        target['artifact_sha256'],offline_cache_files=cell['offline_handoff']['files'])
    require(seen==stages and result['dependency_manifest']==rows[4]['frozen_dependencies'],'pipeline mismatch')
    return dict(cell,records=ordered,pipeline=result)


def admission_checks(report,release,table,tmp):
    """Challenge the existing PG03/STAT contracts, never authorize or fit estimates."""
    import stat_gate
    from verify import ROOT,P2,rows,keys,digest,VERSIONS
    p2=ROOT/P2
    pin='0c67c1c3badf7ba15f90205fa7a1d8718bcaeff9fbec8c91723f1b756b087617'
    require(digest(p2)==pin,'P2 identity')
    plan=tmp/'plan'
    for script,args in [('prepare_stage2',['--include-yanked-exact-pin']),('select_stage2_pilot',[])]:
        verify(release)
        subprocess.run([sys.executable,'-IB',str(release/'package/scripts'/(script+'.py')),
                        '--results',str(p2),'--output',str(plan),*args],check=True,timeout=30,
                        stdout=subprocess.PIPE)
        verify(release)
    require(digest(p2)==pin,'P2 drift')
    cohort=rows(plan/'stage2_cohort.csv')
    stat_gate.validate_cohort(cohort,rows(p2))
    ids=[r['target_id'] for r in rows(plan/'stage2_1_pilot_targets.csv')]
    audit=archive.decode((plan/'stage2_1_pilot_audit.json').read_bytes())
    require(len(ids)==len(set(ids))==12 and ids==[r['target_id'] for r in audit['selected_targets']],'pilot plan')
    pilot={(t,v,PLATFORM) for t in ids for v in VERSIONS}
    standard,yanked=[{(r['target_id'],v,PLATFORM) for r in cohort if r['usability_status']==status
                      for v in VERSIONS} for status in ('usable','yanked_release')]
    full=standard|yanked
    require((len(standard),len(yanked),len(full))==(1149,6,1155),'full plan')
    keys(rows(plan/'stage2_environment_plan.csv'),full)
    exported=rows(table)
    observed={tuple(r['key']):r['statistical_endpoint'] for r in report['measurement_reviews']}
    require(len(observed)==3 and all(v is None for v in observed.values()),'unresolved endpoints')
    keys(exported,set(observed))
    rejected={}
    def refuse(label,fn,reason):
        try:fn()
        except ValueError as e:
            require(str(e)==reason,'unrelated rejection '+label+': '+str(e))
            rejected[label]=str(e)
        else:raise ValueError('unexpected admission '+label)
    for name,expected in [('pilot',pilot),('full',full)]:
        refuse(name,lambda:keys(exported,expected),str(dict(missing=len(expected),extra=3)))
    from measured_endpoints import validate
    refuse('reviewed_matrix',lambda:validate(cohort,exported,report['measurement_reviews'],VERSIONS),'endpoint matrix')
    refuse('full_observations',lambda:stat_gate.validate_endpoints(cohort,exported,VERSIONS),'observations')
    # Even with all three controls treated as in-domain, null cannot pass as zero.
    refuse('binary',lambda:stat_gate.validate_binary(observed,dict.fromkeys(observed,1)),'nonbinary')
    return dict(rejected=rejected,design_rows=len(cohort),p2_sha256=pin,
                pilot=len(pilot),standard=len(standard),yanked=len(yanked),
                plan_sha256=digest(plan/'stage2_environment_plan.csv'),selection_sha256=digest(plan/'stage2_1_pilot_targets.csv'))


def prohibit_analysis(report):
    require(len(report['measurement_reviews'])==3,'missing observations')
    for r in report['measurement_reviews']:
        require(r['measurement_validity']=='INCONCLUSIVE' and r['statistical_endpoint'] is None and
                r['production_eligible'] is False and 'leaf_terminal_unproven' in r['diagnostic_signals'],
                'measurement promotion')
    raise PermissionError('synthetic evidence and unresolved terminal events')


def replay(raw,out,tmp):
    run=archive.decode((raw/f'{RUN}.run.json').read_bytes())
    artifact,=archive.decode((raw/f'{RUN}.artifacts.json').read_bytes())['artifacts']
    archive.identity(run,artifact,COMMIT,RUN,ART)
    blob=(raw/f'{ART}.zip').read_bytes()
    require(hashlib.sha256(blob).hexdigest()==PIN,'pinned archive')
    archive.unpack(blob,artifact,tmp)
    os.environ.update(GITHUB_SHA=COMMIT,GITHUB_RUN_ID=str(RUN),GITHUB_RUN_ATTEMPT='1')
    archive.inspect(tmp,COMMIT,RUN)
    release=tmp/'release'
    extract(release)
    sys.path.insert(0,str(release/'package/src'))
    cells={}
    for v in IMAGES:
        cell=reconstruct(archive.decode((tmp/'cold-probe'/(v+'.json')).read_bytes()))
        cells[cell['target_id'],v,PLATFORM]=cell
    out.mkdir()
    source=out/'synthetic-replay.jsonl'
    table=out/'synthetic-replay.csv'
    data=b''.join(canonical(c['pipeline'])+b'\n' for c in cells.values())
    source.write_bytes(data)
    verify(release)
    subprocess.run([sys.executable,'-IB',str(release/'package/scripts/export_stage2_results.py'),
        '--results-jsonl',str(source),'--output-csv',str(table)],check=True,timeout=30)
    verify(release)
    require(source.read_bytes()==data,'replay drift')
    report=evaluate(cells,data,table.read_bytes(),proxy=True)
    report['gate_challenge']=admission_checks(report,release,table,tmp)
    try:prohibit_analysis(report)
    except PermissionError as exc:
        report.update(scope='synthetic offline replay',decision='HOLD',reason=str(exc),
            times='replay clock only',weight='synthetic unit weight',artifact_sha256=PIN,
            run_id=RUN,artifact_id=ART,commit=COMMIT,attempt=1)
    else:raise RuntimeError('missing statistical block')
    (out/'measurement.json').write_bytes(canonical(report))
    for r in report['measurement_reviews']:
        print(r['key'],r['install'],r['import_smoke_test'],r['measurement_validity'],r['statistical_endpoint'])
    return report


if __name__=='__main__':
    with tempfile.TemporaryDirectory() as tmp:
        replay(Path(sys.argv[1]),Path(sys.argv[2]),Path(tmp))
