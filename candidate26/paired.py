"""Index synthetic host observations. Never authorize installation or production."""
import hashlib
import json
import os
import re
from report_guard import unique
from pathlib import Path
from runtime26 import fingerprint
from stage_review import review_stage, summarize

VERSIONS=('3.11','3.12','3.13')
STAGES='metadata_verification artifact_acquisition artifact_integrity_verification compatibility_inspection dependency_resolution dependency_acquisition build_and_installation import_smoke_test evidence_archival'.split()
PROBES=('short','oom','exit137','pids')


def need(ok,why):
    if not ok:
        raise ValueError(why)


def plan():
    for v in VERSIONS:
        for stage in PROBES:
            yield 'admission/'+v+'-'+stage+'.json',v,[stage]
        yield 'admitted/'+v+'.json',v,STAGES
        yield 'joined/'+v+'.json',v,STAGES
        yield 'onefile/'+v+'.json',v,['dependency_acquisition']


def identity(r,expected,seen):
    need(r['synthetic'] is True and r['admission_probe'] is True and
         all(r[k]==x for k,x in expected.items()),'identity')
    for k in ('execution_id','container','anchor','parent'):
        token=r[k]
        need(type(token) is str and token and token not in seen,'reused identity')
        seen.add(token)


def inventory(root):
    """Only permit the pinned transfer members belonging to the three joined cells."""
    from pipeline_export import verify_transfers
    expected={name for name,_,_ in plan()}|{'admitted/'+v+'.diagnostic.json' for v in VERSIONS}
    content={}
    folders=set()
    for d in ('admitted','admission','onefile','joined'):
        need(not (root/d).is_symlink(),'directory')
        for p in (root/d).iterdir():
            need(not p.is_symlink(),'member')
            if d=='joined' and p.is_dir():
                need(re.fullmatch('[0-9a-f]{32}',p.name),'transfer directory')
                folders.add(p.name)
                continue
            name=str(p.relative_to(root))
            need(name in expected and p.is_file() and p.stat().st_nlink==1,'member')
            content[name]=p.read_bytes()
    need(set(content)==expected,'inventory')
    hashes={}
    for v in VERSIONS:
        cell=json.loads(content['joined/'+v+'.json'],object_pairs_hook=unique)
        uid=cell['cell_id']
        need(uid in folders and cell['key'][1]==v,'transfer owner')
        folders.remove(uid)
        for member,pin in verify_transfers(root/'joined',cell).items():
            hashes['joined/'+uid+'/'+member]=pin
    need(not folders,'orphan transfer')
    return content,hashes


def joined_export(root,content):
    from measurement_review import evaluate, PLATFORM
    from stage_review import digest
    folder=root/'joined-export'
    names={'synthetic.jsonl','synthetic.csv','measurement.json','status.json'}
    need(not folder.is_symlink() and {p.name for p in folder.iterdir()}==names,'export inventory')
    files={}
    for name in names:
        p=folder/name
        need(not p.is_symlink() and p.is_file() and p.stat().st_nlink==1,'export member')
        files[name]=p.read_bytes()
    cells={}
    for v in VERSIONS:
        cell=json.loads(content['joined/'+v+'.json'],object_pairs_hook=unique)
        from dependency_chain import PINS
        from offline_snapshot import review
        review(cell["records"],STAGES,PINS,cell["loop"])
        cells[cell['key'][0],v,PLATFORM]=cell
    report=evaluate(cells,files['synthetic.jsonl'],files['synthetic.csv'],proxy=True)
    need(digest(json.loads(files['measurement.json'],object_pairs_hook=unique))==digest(report),
         'measurement drift')
    status=dict(scope='synthetic',production_eligible=False,measurement_validity='INCONCLUSIVE',
                raw=report['source_sha256'],table=report['csv_sha256'])
    need(digest(json.loads(files['status.json'],object_pairs_hook=unique))==digest(status),'status drift')
    return {'joined-export/'+k:v for k,v in files.items()}


def index(root,run,attempt,commit):
    images=json.loads((Path(__file__).resolve().parents[1]/'audit25/images.json').read_bytes())
    need(attempt=='1' and set(images)==set(VERSIONS),'baseline')
    content,transfers=inventory(root)
    content.update(joined_export(root,content))
    seen=set()
    output=[]
    intervals=[]
    for name,v,stages in plan():
        c=json.loads(content[name],object_pairs_hook=unique)
        rows=c.get('records',[c])
        need(c['cleanup'] is True and [r['stage'] for r in rows]==stages,'stages')
        pins=dict(run_id=run,attempt=attempt,commit=commit,image=images[v],fingerprint=fingerprint)
        need(all(c[k]==x for k,x in pins.items()) and c['synthetic'] is True,'cell')
        if name.startswith(('joined/','onefile/')):
            need(c['proxy_removed'] is c['network_removed'] is True and c['production_eligible'] is False,'network cleanup')
        if name.startswith('admitted/'):
            report=json.loads(content['admitted/'+v+'.diagnostic.json'])
            need(report==summarize(c,STAGES),'diagnostic')
        for i,r in enumerate(rows):
            identity(r,dict(pins,python_version=v),seen)
            intervals.append((r['anchor_before']['t'],r['anchor_after']['t']))
            review=review_stage(r,c['cleanup'])
            wake=r['pid_wakeup']
            need(all(wake[k]==r[k] for k in ('container','leaf_inode','execution_id')) and
                 r['leaf_watch']['armed']<=wake['armed']<=r['before_release']['started'] and
                 wake['initial']==r['admission_metrics']['pids.events'] and
                 0<=wake['short_waits']<=wake['waits']<=len(r['samples']),'pid watch')
            pressure=r['stage'] in ('oom','pids')
            need('evidence_invalid' not in review['signals'] and
                 review['measurement_validity']==('invalid' if pressure else 'INCONCLUSIVE'),'diagnostic validity '+name+' '+r['stage']+' '+str(review['signals']))
            need(review['installation_endpoint'] is review['import_endpoint'] is None,'premature endpoint')
            if pressure:
                key='oom_kill' if r['stage']=='oom' else 'max'
                need(review['event_floor']['counters'][key]['signal']=='observed','direct resource evidence missing')
            if name.startswith('joined/'):
                need(c['complete'] is True and len(c['reviews'])==9 and c['reviews'][i]==review,'joined diagnostic')
            output.append(dict(path=name,offset=i,review=review))
    intervals.sort()
    need(len(output)==69 and all(a<b for a,b in intervals) and
         all(x[1]<y[0] for x,y in zip(intervals,intervals[1:])),'overlap')
    return dict(scope='synthetic',production='HOLD',run=run,attempt=attempt,commit=commit,
                files={k:hashlib.sha256(v).hexdigest() for k,v in content.items()}|transfers,rows=output)


if __name__=='__main__':
    root=Path(os.environ['RUNNER_TEMP'])
    result=index(root,os.environ['GITHUB_RUN_ID'],os.environ['GITHUB_RUN_ATTEMPT'],os.environ['GITHUB_SHA'])
    with (root/'paired.json').open('x') as out:
        json.dump(result,out,sort_keys=True,allow_nan=False)
