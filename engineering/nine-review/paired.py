"""Offline simultaneous-domain audit; reads are bracketed, never assumed atomic."""
import pathlib,sys,copy,json
sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
from scope_review import data,version,require,get,commit,run,artifact
def check(r,s,a):
    tail=get(r['id']+'/1/result')['tail']
    parent=r['allocation'][1]
    leaf=r['start']['group']
    files={}
    points=[]
    previous=[0,0]
    for record,ref,lo,hi in [(s['opening']['peaks'],s['opening']['snapshot'],s['opening']['snapshot']['end'],r['start']['begin']),
                            (r['peaks'],r['start'],r['start']['end'],r['released']),
                            (a['peaks'],a['snapshot'],a['snapshot']['end'],tail['begin'])]:
        require(record['groups']==[parent,leaf] and len(record['reads'])==8,'domain')
        require(lo<record['begin']<record['end']<hi,'phase')
        last=record['begin']
        values=[[],[]]
        for i,(group,ident,name,n,t) in enumerate(record['reads']):
            side=(0,0,1,1,1,1,0,0)[i]
            require(group==[parent,leaf][side] and name==['memory.current','memory.peak'][i%2],'read source')
            require(files.setdefault((side,name),ident)==ident and ident[0]==group[0],'read identity')
            require(last<=t<=record['end'] and type(n) is int and n>=0,'read clock')
            last=t
            values[side].append(n)
        for k,(current,peak,second,end) in enumerate(values):
            require(previous[k]<=peak<=end and current<=peak and second<=end,'peak drift')
            previous[k]=end
        require(files[1,'memory.peak']==ref['entries'][4][1] and values[1][1]>=int(ref['entries'][4][2]),'leaf source')
        points.append(values)
    require(len(set(map(tuple,files.values())))==4 and files[0,'memory.peak']==r['empty_after']['entries'][4][1],'parent source')
    require([[side[1::2] for side in point] for point in points]==r['peak_points'],'summary')
    final=[int(t['entries'][4][2]) for t in (r['empty_after'],tail)]
    require(all(x>=y for x,y in zip(final,previous)),'final regression')
    return dict(stage=r['stage'],version=version,execution_id=r['execution_id'],run=run,commit=commit,artifact=artifact['id'],
        readings=points,peak_delta=[p[0][3]-p[1][3] for p in points],current_delta=[p[0][2]-p[1][2] for p in points],
        post_delete_change=final[0]-previous[0],pre_delete_leaf_change=final[1]-previous[1],final=final,
        terminal='INCONCLUSIVE',production_eligible=False)
rows=[]
for item in data.values():
    rows.append(check(*item))
    for change,reason in [(lambda r:r['peaks'].update(groups=[]),'domain'),
                          (lambda r:r['peaks']['reads'][2].__setitem__(2,'memory.peak'),'read source'),
                          (lambda r:r['peaks']['reads'][1].__setitem__(3,0),'peak drift'),
                          (lambda r:r.update(peak_points=[]),'summary')]:
        bad=copy.deepcopy(item)
        change(bad[0])
        try:check(*bad)
        except ValueError as e:require(str(e)==reason,'wrong rejection')
        else:raise ValueError('mutation accepted')
pathlib.Path(version+'-paired.json').write_text(json.dumps(rows,indent=2))
print(version,len(rows),'paired',len(rows)*4,'mutations rejected')
