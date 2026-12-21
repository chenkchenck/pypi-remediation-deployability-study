"""Read-only nine-stage synthetic review. No statistical outcome."""
import sys,pathlib,csv,json,re,copy
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
import verify,source_check,volume_check,proxy_check,anchors,lifecycle
from audit import version,commit,run,z,sha,artifact,base,stages
from volume_check import v
b=v['volume_guard']['binding']
from continuity import data,require
assert sha(pathlib.Path('diagnose.py').read_bytes())=='9aa82d51bc4e2aae238ea78ccf64c8b8213e7cbccdb0601c67ee37b7120e501e'
import diagnose
def validate(rows):
    seen=set()
    cell=v['execution_id']
    require(re.fullmatch('[a-f0-9]{32}',cell) and cell==b['execution']==v['bridge']['cell'],'cell')
    require(list(rows)==list(stages) and len(rows)==9,'order')
    for name,rec in zip(stages,v['records']):
        r=rows[name]
        uid=r['execution_id']
        require(re.fullmatch('[a-f0-9]{32}',uid) and uid!=cell and uid not in seen,'reuse')
        seen.add(uid)
        require(rec['execution_id']==uid and rec['container']==r['id'] and rec['stage']==name,'receipt')
        for k,val in dict(stage=name,commit=commit,attempt='1',run_id=str(run),joined_cell=cell,target_id='synthetic-'+cell,
                          python_version=version,image=v['key'][1],resource_sha256=v['fingerprint'],synthetic=True,production=False).items():
            require(type(r[k]) is type(val) and r[k]==val,k)
rows={k:d[0] for k,d in data.items()}
validate(rows)
for k in ['commit','attempt','run_id','joined_cell','target_id','python_version','image','resource_sha256','execution_id','production']:
    bad=copy.deepcopy(rows)
    bad[stages[-1]][k]=rows[stages[0]][k] if k=='execution_id' else None
    try:validate(bad)
    except ValueError as e:assert str(e)==('reuse' if k=='execution_id' else k)
    else:raise RuntimeError(k)
out=[]
for stage,(r,start,entry) in data.items():
    facts=lifecycle.inspect(r,start['opening'],entry,base.name)
    log=dict(stdout=r['stdout'],stderr=r['stderr'],exit_code=facts['exit_code'])
    note=diagnose.diagnose(dict(failure_stage=stage,evidence_manifest=dict(stage_logs={stage:log})),facts['runtime_oom'])
    note.pop('failure_stage')
    item={k:r[k] for k in ('stage','execution_id','joined_cell','target_id','run_id','attempt','commit','resource_sha256','python_version','image','synthetic')}
    item.update(facts,diagnostics=note,artifact_id=artifact['id'],source_sha256=sha(z.read(stage+'.json')),
                measurement_validity='INCONCLUSIVE',statistical_endpoint=None)
    out.append(item)
def values(item):
    return {k:v if type(v)==str else json.dumps(v,sort_keys=True) for k,v in item.items()}
p=pathlib.Path(version+'-synthetic.jsonl')
p.write_text(''.join(json.dumps(x)+'\n' for x in out))
with p.with_suffix('.csv').open('w',newline='') as f:
    writer=csv.DictWriter(f,fieldnames=list(out[0]))
    writer.writeheader()
    writer.writerows(map(values,out))
assert list(map(json.loads,p.read_text().splitlines()))==out
with p.with_suffix('.csv').open(newline='') as f:assert list(csv.DictReader(f))==list(map(values,out))
print(version,len(out),'synthetic stages, 10 identity negatives, INCONCLUSIVE')
