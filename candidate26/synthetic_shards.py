"""Synthetic intake through frozen analysis. No grant, installation or live observations."""
import csv, io, itertools, os, sys, tempfile
from pathlib import Path
import numpy as np

sys.path.insert(0,str(Path(__file__).resolve().parent))
from stat_reference import reference
import run
from measured_endpoints import validate_pilot, validate_full
from test_outcome_guard import fixture
from outcome_guard import STAGES, PLATFORM, encode, sha, projection, require
from runtime26 import fingerprint


def truth(t,v):
    return int(sha((t+v).encode())[:2],16)%2


def cell(name,d,v,identity):
    t=d['target_id']
    y=truth(t,v)
    failed_import=y and int(t,16)%5==0
    reason=('package_failure' if failed_import else None) if y else 'dependency_resolution_failure'
    r=fixture(reason)
    r.update({k:d[k] for k in ('target_id','canonical_name','canonical_version','design_weight',
                                'size_tier','sampling_cell') if k in d})
    image=run.IMAGES[v]
    r.update(python_version=v,image_digest=image.split('@')[1])
    stages=[]
    r['evidence_manifest']['measurement_tool_error_reasons']=[]
    for s,log in r['evidence_manifest']['stage_logs'].items():
        eid='synthetic-'+name+'-'+t+'-'+v+'-'+s
        report='ok' if y else 'not_expected_on_nonzero_exit'
        log.update(execution_id=eid,stdout='',stderr='fixture failure' if log['exit_code'] else '',
                   audit_status='ok' if s in STAGES[4:6] else 'not_applicable',
                   report_parse_status=report if s==STAGES[4] else 'not_applicable')
        stages.append(dict(stage=s,execution_id=eid,log_sha256=sha(encode(log,True)),
                           host=dict(execution_id=eid,measurement_validity='valid',signals=[])))
    key=[t,v,PLATFORM]
    review=dict(**identity,scope='synthetic',key=key,image=image,fingerprint=fingerprint,
                cell_sha256=sha(encode([name,key])),shard=name,stages=stages,record_sha256=sha(encode(r)),
                install='success' if y else 'failed',build='success' if y else 'not_applicable',
                import_smoke_test=('failed' if failed_import else 'success') if y else 'not_applicable',
                failure_stage=r['failure_stage'],original_category=reason,measurement_validity='valid',
                production_eligible=True,issues=[],infrastructure_error=False,statistical_endpoint=y)
    return r,review


def generate(out,groups,identity):
    parts,hosts,pairs={},[],{}
    for name,group in groups.items():
        records,reviews=zip(*(cell(name,d,v,identity) for d,v in group))
        raw=b''.join(encode(r)+b'\n' for r in records)
        digest=sha(raw)
        rows=[projection(r,digest) for r in records]
        stream=io.StringIO(newline='')
        writer=csv.DictWriter(stream,fieldnames=list(rows[0]))
        writer.writeheader()
        writer.writerows(rows)
        parts[name]=raw,stream.getvalue().encode()
        for ext,blob in zip(('.jsonl','.csv'),parts[name],strict=True):
            (out/(name+ext)).write_bytes(blob)
        for row,h in zip(rows,reviews,strict=True):
            pairs[tuple(h['key'])]=sha(encode([row,h]))
        hosts.extend(reviews)
    run.write(out/('pilot-hosts.json' if 'pilot' in groups else 'full-hosts.json'),hosts)
    pins=dict(**identity,pairs=pairs,shards={k:list(map(sha,p)) for k,p in parts.items()})
    return parts,hosts,pins


def compare(data,analysis):
    u=np.array([int(d['usability_status']=='usable') for d in data])
    ys={v:u*np.array([truth(d['target_id'],v) for d in data]) for v in run.VERSIONS}
    comparisons=[]
    for a,b in [(v,None) for v in ys]+list(itertools.combinations(ys,2)):
        if b:
            stats=analysis['paired_environment_differences'][f'python_{b}_minus_{a}_{PLATFORM}']
        else:
            stats=analysis['environment_estimates'][f'python_{a}_{PLATFORM}']
        for domain,label in [(np.ones(len(u)),'end_to_end_paired_diff' if b else 'end_to_end'),
                             (u,'conditional_domain_paired_diff' if b else 'conditional_on_metadata_usable')]:
            est,var,df,ci=reference(data,ys[b]-ys[a] if b else ys[a],domain,bool(b))
            result=stats[label]
            actual=[result[k] for k in ('estimate','variance','df_satterthwaite')]
            np.testing.assert_allclose([est,var,df],actual,rtol=1e-10,atol=1e-13,equal_nan=False)
            np.testing.assert_allclose(ci,result['ci95'],rtol=0,atol=1e-9,equal_nan=False)
            comparisons.append([a,b,label,est,var,df,*ci])
    return comparisons


def exercise(out,identity):
    expected=run.plan(out)
    sel=out/'selection'
    pilot=run.selection(sel)
    picks={d['target_id']:d for d in run.rows(sel/run.pilot_csv)}
    parts,hosts,pins=generate(out,{'pilot':[(picks[t],v) for t,v,p in sorted(pilot)]},identity)
    selection=[(sel/f).read_bytes() for f in (run.pilot_csv,run.audit)]
    pins.update(selection=list(map(sha,selection)))
    pilot_result=validate_pilot(*parts['pilot'],*selection,hosts,trusted=pins)
    data=run.stat_gate.fixed_sample()
    eligible=sorted((r for r in data if r['usability_status'] in ('usable','yanked_release')),
                    key=lambda r:r['target_id'])
    groups={f'{v}-{i}':[(d,v) for d in eligible[i::2]] for v in run.VERSIONS for i in range(2)}
    parts,hosts,pins=generate(out,groups,identity)
    full=validate_full(parts,hosts,trusted=pins)
    try:
        validate_full(dict(list(parts.items())[1:]),hosts,trusted=pins)
    except ValueError as e:
        require(str(e)=='six shards','wrong rejection')
    else:
        raise RuntimeError('missing shard accepted')
    merged=out/'merged.csv'
    run.execute('scripts/merge_stage2_matrix.py','--inputs',*[out/(k+'.csv') for k in parts],
                '--output',merged,'--expected-python-versions',','.join(run.VERSIONS),
                '--expected-targets-csv',out/'stage2_environment_plan.csv')
    rows=run.rows(merged)
    run.keys(rows,expected)
    yanked={d['target_id'] for d in data if d['usability_status']=='yanked_release'}
    sensitivity=[r for r in rows if r['target_id'] in yanked]
    require(len(rows)==1155 and len(sensitivity)==6,'sensitivity')
    run.write(out/'exact_pin.json',sensitivity)
    cohort=out/'stage2_cohort.csv'
    run.stat_gate.validate_endpoints(run.rows(cohort),rows,run.VERSIONS)
    run.execute('scripts/analyze_stage2.py','--cohort',cohort,'--results',merged,
                '--output',out/'analysis.json','--infra-policy','fail')
    analysis=run.read(out/'analysis.json')
    require(analysis['infra_policy']=='fail','infra policy')
    comparisons=compare(data,analysis)
    run.write(out/'report.json',dict(scope='synthetic',authorized=False,identity=identity,
              pilot=pilot_result,full=full,missing_shard='rejected',standard=1149,yanked=6,
              reference=comparisons,controls_sha256=sha((out/"control-review.json").read_bytes()),
              files=run.files(out)))


if __name__=='__main__':
    identity=dict(commit=run.command('git','rev-parse','HEAD'),run_id=os.environ['GITHUB_RUN_ID'],
                  attempt=os.environ['GITHUB_RUN_ATTEMPT'])
    require(identity['commit']==os.environ['GITHUB_SHA'],'checkout')
    out=Path(sys.argv[1]).resolve()/'synthetic'
    raw=(out.parent/'control-review.json').read_bytes()
    controls=run.json.loads(raw)
    require(controls['identity']==identity and controls['scope']=='synthetic'
            and controls['production_eligible'] is controls['independent_authority'] is False
            and controls['terminal']=='INCONCLUSIVE'
            and [c['version'] for c in controls['controls']]==list(run.VERSIONS)
            and all(len(c['resource'])==len(c['observations'])==10
                    and c['production_eligible'] is False and c['terminal']=='INCONCLUSIVE'
                    and c['measurement_validity']=='review' for c in controls['controls']),
            'synthetic control scope')
    out.mkdir()
    (out/'control-review.json').write_bytes(raw)
    from control_outcomes import observed,counterexamples
    outcomes=[observed(out.parent/'controls'/('synthetic-dual-'+c['version']),c,identity)
              for c in controls['controls']]
    run.write(out/'control-outcomes.json',outcomes)
    run.write(out/'control-rejections.json',{
        v:counterexamples(out.parent/'controls'/('synthetic-dual-'+v)) for v in run.VERSIONS})
    with tempfile.TemporaryDirectory() as tmp:
        run.release=Path(tmp)/'release'
        run.pkg=run.release/'package'
        run.extract(run.release)
        exercise(out,identity)
