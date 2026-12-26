"""Offline cross-check of three observed kernel snapshots. No production authority."""
import re

ORDER=('cgroup.events','pids.current','memory.events','pids.events','memory.peak','cpu.stat',
       'memory.events','pids.events','pids.current','cgroup.events')
REQUIRED={'memory.events':{'low','high','max','oom','oom_kill'},'pids.events':{'max'},
          'cpu.stat':{'usage_usec','system_usec','user_usec'},'cgroup.events':{'populated','frozen'}}

def require(ok,message):
    if not ok:raise ValueError(message)

def number(raw):
    require(type(raw) is str and re.fullmatch('0|[1-9][0-9]{0,19}',raw) and int(raw)<2**64,'unsigned counter')
    return int(raw)

def parse(name,raw):
    if name not in REQUIRED:return number(raw)
    fields={}
    for line in raw.splitlines():
        pair=line.split()
        require(len(pair)==2 and pair[0] not in fields,'counter field')
        fields[pair[0]]=number(pair[1])
    require(REQUIRED[name]<=fields.keys(),'counter inventory')
    return fields

def readback(trace,group,files,pids):
    require(trace['group']==group,'group mismatch')
    require(tuple(e[0] for e in trace['entries'])==ORDER,'sample inventory')
    values={}
    last=trace['begin']
    for name,ident,raw,t in trace['entries']:
        require(type(t) is int and last<=t<=trace['end'],'sample time')
        last=t
        require(len(ident)==2 and all(type(x) is int and x>0 for x in ident)
                and ident[0]==group[0] and files.setdefault(name,ident)==ident,'file identity')
        value=parse(name,raw)
        require(values.setdefault(name,value)==value,'unstable sample')
    require(len(set(map(tuple,files.values())))==len(files),'file alias')
    require(values['pids.current']==pids and values['cgroup.events']['populated']==int(pids>0)
            and values['cgroup.events']['frozen']==0,'sample membership')
    return values

def inspect(row,opening,entry,parent):
    parent+="/measurement-"+row["execution_id"]
    require(row['membership']=='0::/'+parent+'/'+row['id'] and
            row['host']['CgroupParent']=='/'+parent,'scope binding')
    require(row['verdict']==dict(consistent=True,production_eligible=False,terminal='INCONCLUSIVE')
            and row['journal']['terminal']=='INCONCLUSIVE' and row['journal']['production_eligible'] is False,
            'unsupported verdict')
    state=row['state']
    require(state['Status']=='exited' and state['Pid']==0 and not state['Error']
            and all(state[k] is False for k in ('Running','Paused','Dead','Restarting'))
            and type(state['ExitCode']) is int and state['ExitCode']==row['attached']
            and type(state['OOMKilled']) is bool,'runtime state')
    group=row['start']['group']
    files={}
    early=opening['snapshot']
    final=entry['snapshot']
    require(early['end']<row['start']['begin'] and row['start']['end']<row['released']
            <entry['entered']<final['begin']<final['end']<row['checked']<row['closed']['at'],'lifecycle order')
    traces=[readback(trace,group,files,n) for trace,n in
            [(early,len(opening['init']['threads'])),(row['start'],1),(final,0)]]
    for old,new in zip(traces,traces[1:]):
        require(new['memory.peak']>=old['memory.peak']>0,'memory peak rollback')
        require(new['cpu.stat'].keys()==old['cpu.stat'].keys() and
                all(new['cpu.stat'][k]>=old['cpu.stat'][k] for k in REQUIRED['cpu.stat']),'CPU rollback')
    for name in ('memory.events','pids.events'):
        last=traces[-1][name]
        require(all(t[name].keys()==last.keys() and not any(t[name].values()) for t in traces[:2]),'admission counters')
        for point in ('baseline','end'):
            counts=row[point][name]
            require(counts.keys()==last.keys() and all(type(n) is int and n>=0 for n in counts.values()),'parent inventory')
        diff={k:row['end'][name][k]-row['baseline'][name][k] for k in last}
        require(diff==last==row['event_span'][name] and row['closed']['counts'][name]==row['end'][name],'event delta')
    end=traces[-1]
    require(state['OOMKilled'] is (end['memory.events']['oom_kill']>0),'OOM disagreement')
    return dict(prestart=early['begin'],release=row['released'],predelete=final['end'],
                postdelete=row['closed']['at'],container=row['id'],group=group,
                peak_bytes=end['memory.peak'],cpu_usec=end['cpu.stat']['usage_usec'],
                events=row['event_span'],runtime_oom=state['OOMKilled'],exit_code=state['ExitCode'],
                observed_window='consistent',terminal='INCONCLUSIVE',production_eligible=False)
