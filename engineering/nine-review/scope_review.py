"""Independent nested cgroup reconciliation. Synthetic only."""
import sys,pathlib,json,copy,os
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
import verify,anchors
from audit import get,z,version,times,base,commit,run,artifact
from continuity import data
from lifecycle import require,readback
mount,=get('hierarchy')
left,right=mount.split(' - ')
require(left.split()[3:5]==['/','/sys/fs/cgroup'] and right.split()[0]=='cgroup2','hierarchy')
for flags in (left.split()[5],right.split()[2]):
    require(not set(flags.split(',')) & {'memory_localevents','pids_localevents'},'propagation')
device=os.makedev(*map(int,left.split()[2].split(':')))
root,anchor=get('anchor')['group']
def measure(r,opening):
    name,cid=r['stage'],r['id']
    group=r['allocation'][1]
    require(r['allocation']==[root,opening['parent']] and r['group_removed'] is True,'retained binding')
    require(z.read(cid+'.scope')==r['execution_id'].encode(),'marker')
    before,after=r['empty_before'],r['empty_after']
    require(times[name+':create']<r['outer_before']['at']<before['begin']<before['end']<opening['snapshot']['begin']
            and r['peer']['end']<r['inner_closed']['at']<after['begin']<after['end']<r['closed']['at']<times[name+':removed'],'scope clock')
    require(r['outer_before']['parent']==root==r['closed']['parent'] and r['inner_closed']['parent']==group,'lineage')
    ids={}
    a,b=[readback(s,group,ids,0) for s in (before,after)]
    require(not a['memory.peak'] and not any(a['cpu.stat'].values()),'dirty scope')
    tail=get(cid+'/1/result')['tail']
    leaf=readback(tail,r['start']['group'],{},0)
    require(r['closed']['counts']==r['outer_after'] and r['end']==r['inner_closed']['counts'],'closure')
    for k in ['memory.events','pids.events']:
        require(a[k]==r['baseline'][k] and not any(a[k].values()),'dirty counters')
        require(b[k]==r['end'][k]==leaf[k]==r['event_span'][k],'aggregate events')
        require({n:v-r['outer_before']['counts'][k][n] for n,v in r['outer_after'][k].items()}==b[k],'outer counters')
    peak=b['memory.peak']
    cpu=b['cpu.stat']['usage_usec']
    expected=dict(peak_bytes=peak,cpu_usec=cpu,peak_difference=peak-leaf['memory.peak'],
        cpu_difference=cpu-leaf['cpu.stat']['usage_usec'],terminal='INCONCLUSIVE',production_eligible=False)
    require(expected['peak_difference']>=0 and expected['cpu_difference']>=0 and
            json.dumps(r['retained'],sort_keys=True)==json.dumps(expected,sort_keys=True),'scope totals')
    return dict(expected,leaf_peak=leaf['memory.peak'],leaf_cpu=leaf['cpu.stat']['usage_usec'],
        stage=name,execution_id=r['execution_id'],run=run,commit=commit,version=version,artifact_id=artifact['id'])
used={tuple(root),tuple(anchor)}
records=[]
rejects=0
for r,s,_ in data.values():
    for group in (r['allocation'][1],r['start']['group']):
        require(group[0]==device and tuple(group) not in used,'reuse')
        used.add(tuple(group))
    records.append(measure(r,s['opening']))
    for change,why in [(lambda q:q.update(group_removed=False),'retained binding'),
                       (lambda q:q['empty_before']['entries'][4].__setitem__(2,'1'),'dirty scope'),
                       (lambda q:q['empty_after'].update(group=root),'group mismatch'),
                       (lambda q:q['retained'].update(peak_difference=-1),'scope totals'),
                       (lambda q:q['outer_before']['counts']['pids.events'].update(max=1),'outer counters'),
                       (lambda q:q['retained'].update(terminal='PASS'),'scope totals')]:
        q=copy.deepcopy(r)
        change(q)
        try:measure(q,s['opening'])
        except ValueError as exc:require(str(exc)==why,'rejection reason '+str(exc))
        else:raise ValueError('accepted '+why)
        rejects+=1
require(len(used)==20 and rejects==54,'coverage')
pathlib.Path(version+'-scopes.json').write_text(json.dumps(records,indent=2))
print(version,len(used),'distinct cgroups',rejects,'rejected')
