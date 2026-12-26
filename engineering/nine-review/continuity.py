import sys,pathlib; sys.path.insert(0,str(pathlib.Path(__file__).resolve().parent))
"""Additional independent checks over the child and surviving parent snapshots."""
import json
from audit import z,get,summary,times,base
from lifecycle import inspect
def require(value,reason):
    if not value:raise ValueError(reason)
def verify(data,closing):
    last=None
    leaves=set()
    for stage,(r,start,a) in data.items():
        initial=r['start']
        early=start['opening']['snapshot']
        parent=start['opening']['parent']
        init=start['opening']['init']
        tids=init['threads']
        require(init['pid']==r['pid'] and init['birth']==r['birth'] and r['pid'] in tids and
                tids==sorted(set(tids)) and 1<=len(tids)<=128,'init identity')
        require(all(raw=='1' for k,_,raw,_ in initial['entries'] if k=='pids.current'),'release PID')

        require(times[stage+':create']<start['entered']<early['begin']<early['end']<initial['begin'],'early chronology')
        require(early['group']==initial['group']==a['snapshot']['group'] and
                tuple(early['group']) not in leaves,'leaf binding')
        leaves.add(tuple(early['group']))
        require([e[:2] for e in early['entries']]==[e[:2] for e in initial['entries']],'file binding')
        require(parent==a['before'][0]==r['inner_closed']['parent'],'parent identity')
        require(r['peer']['end']<r['closed']['at']<times[stage+':removed'],'removal time')
        require(r['closed']['counts']==r['end'],'removal drift')
        if last is None:
            require(not any(v for fields in r['baseline'].values() for v in fields.values()),'dirty start')
        else:
            require(r['closed']['parent']==last['parent'] and r['baseline']==last['counts'],'gap')
        inspect(r,start["opening"],a,base.name)
        last=r['closed']
        for k,_,raw,t in early['entries']:
            require(early['begin']<=t<=early['end'],'entry clock')
            if k in ('memory.events','pids.events'):
                fields={key:int(value) for key,value in map(str.split,raw.splitlines())}
                require(fields==r['initial_events'][k] and not any(fields.values()),'early pressure')
            if k=='pids.current':require(int(raw)==len(tids),'init PID')
        require(int(early['entries'][4][2])<=int(initial['entries'][4][2]),'peak')
    require(last['at']<closing['at']<times['close'] and closing['parent']==last['parent']
            and closing['counts']==last['counts'],'final gap')
    return dict(distinct_leaves=len(leaves),last=last,terminal='INCONCLUSIVE',production='HOLD')
data={name:(get(name+'.json'),get(cid+'.start'),get(cid+'/1/entry')) for name,(cid,*_) in summary.items()}
closing=get('scope-close')
if __name__=='__main__':print(json.dumps(verify(data,closing)))
