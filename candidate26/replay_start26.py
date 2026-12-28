"""Read-only replay on pinned synthetic hosts. No archive imports."""
import sys, json, zipfile, hashlib, copy
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent/'predelete'))
from receipt_diagnostics import replay_resource
from snapshot import need
from offline_plan import STAGES
from closed import ONLINE

def check(root):
    pins=json.loads((root/'51880868594.artifacts.json').read_bytes())['artifacts']
    need({p['id'] for p in pins}=={17884849398,17885268765,17885761446},'artifact coverage')
    counts=[0,0,0]
    for p in pins:
        path=root/(str(p['id'])+'.zip')
        need('sha256:'+hashlib.sha256(path.read_bytes()).hexdigest()==p['digest'],'digest')
        with zipfile.ZipFile(path) as z:
            for stage in STAGES[:4]+list(ONLINE)+STAGES[4:]:
                row=json.loads(z.read(stage+'.json'))
                need(row['run_id']=='51880868594' and row['attempt']=='1' and row['stage']==stage
                     and row['commit']==p['workflow_run']['head_sha'] and row['python_version']==p['name'][-4:],'origin')
                facts=replay_resource(row,z.read)
                need(facts['terminal']=='INCONCLUSIVE','terminal override')
                counts[0]+=1
                print(path.stem,stage,facts['leaf_tail_peak_bytes'],facts['retained_parent_peak_bytes'])
                for field,sub,value,reason in [
                    ('pid',None,row['pid']+1,'init identity'),
                    ('birth',None,row['birth']+1,'init identity'),
                    ('limits','pids.max','129','stage limits'),
                    ('limits','memory.max','max','stage limits'),
                    ('limits','memory.swap.max','1','stage limits'),
                    ('limits','cpu.max','max 100000','stage limits'),
                    ('membership',None,row['anchor_before']['membership'],'stage membership'),
                    ('execution_id',None,'1'*32,'scope marker'),
                    ('allocation',1,row['start']['group'],'scope binding'),
                    ('anchor_final','pid',row['pid'],'anchor drift'),
                    ('inner_closed','at',row['checked'],'inner closure')]:
                    clone=copy.deepcopy(row)
                    if sub is None:clone[field]=value
                    else:clone[field][sub]=value
                    try:replay_resource(clone,z.read)
                    except ValueError as e:
                        need(str(e)==reason,str(e))
                        counts[1]+=1
                    else:counts[2]+=1
    print('original rejected accepted',*counts)
    need(counts==[27,297,0],'coverage')
if __name__=='__main__':check(Path(sys.argv[1]))
