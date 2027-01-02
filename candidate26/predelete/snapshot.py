"""Unprivileged mechanism check. No production dispatch, daemon or credentials."""
import os,time,stat,re
from contextlib import ExitStack

ORDER=('cgroup.events','pids.current','memory.events','pids.events','memory.peak','cpu.stat',
       'memory.events','pids.events','pids.current','cgroup.events')

def need(ok,msg):
    if not ok:raise ValueError(msg)

def number(s):
    need(re.fullmatch('0|[1-9][0-9]{0,19}',s) and int(s)<2**64,'encoding')
    return int(s)

def parse(name,data):
    if name in ('memory.peak','pids.current'):return number(data)
    values={}
    for line in data.splitlines():
        k,v=line.split()
        need(k not in values,'duplicate')
        values[k]=number(v)
    required={'memory.events':{'oom','oom_kill','max','low','high'},'pids.events':{'max'},
              'cpu.stat':{'usage_usec','user_usec','system_usec'},'cgroup.events':{'populated','frozen'}}
    need(required[name]<=values.keys(),'inventory')
    return values

def identity(fd):
    st=os.fstat(fd)
    return [st.st_dev,st.st_ino]

def sample(root,trace,*,mirror=False):
    need(not trace,'preserve trace')
    with ExitStack() as stack:
        def opened(name,dir_fd=None,flags=0):
            fd=os.open(name,os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW|os.O_NONBLOCK|flags,dir_fd=dir_fd)
            stack.callback(os.close,fd)
            return fd
        parent=opened(root,flags=os.O_DIRECTORY)
        trace.update(group=identity(parent),entries=[],begin=time.monotonic_ns())
        for k in ORDER:
            fd=opened(k,parent)
            need(stat.S_ISREG(os.fstat(fd).st_mode),'file type')
            b=os.pread(fd,4096,0)
            need(0<len(b)<4096 and b.endswith(b'\n'),'short read')
            trace['entries'].append([k,identity(fd),b[:-1].decode('ascii'),time.monotonic_ns()])
            if mirror and k=='cpu.stat':
                # Linux adjusts user/system monotonically per cgroup on read.
                # Match the two live observation boundaries in the retained
                # parent. Never substitute its counters for those of the leaf.
                scope=opened('..',parent,os.O_DIRECTORY)
                peer=opened(k,scope)
                need(stat.S_ISREG(os.fstat(peer).st_mode),'peer type')
                raw=os.pread(peer,4096,0)
                need(0<len(raw)<4096 and raw.endswith(b'\n'),'peer read')
                trace['cpu_peer']=[identity(scope),identity(peer),raw[:-1].decode('ascii'),time.monotonic_ns()]
        trace['end']=time.monotonic_ns()

def cpu_progress(before,after):
    # Compare cumulative counters independently. Rounding can prevent exact additivity.
    return all(before[k]<=after[k] for k in ('usage_usec','user_usec','system_usec'))


def validate(start,final,*,last_peak,last_cpu,parent_delta,docker_oom):
    need(start['group']==final['group'],'group replaced')
    first={}
    for trace in (start,final):
        need(tuple(e[0] for e in trace['entries'])==ORDER,'read order')
        last=trace['begin']
        observed={}
        for name,ident,raw,t in trace['entries']:
            need(last<=t<=trace['end'],'clock')
            last=t
            need(first.setdefault(name,ident)==ident and ident[0]==trace['group'][0],'file replaced')
            value=parse(name,raw)
            need(observed.setdefault(name,value)==value,'drift')
        need(len(set(tuple(i) for i in first.values()))==len(first),'alias')
        live=int(trace is start)
        need(observed['cgroup.events']['populated']==observed['pids.current']==live
             and not observed['cgroup.events']['frozen'],'membership')
        if live:base=observed
    need(start['end']<final['begin'],'sequence')
    admission_events(start)
    need(observed['memory.peak']>=last_peak>=base['memory.peak'] and
         cpu_progress(base['cpu.stat'],observed['cpu.stat']) and
         observed['cpu.stat']['usage_usec']>=last_cpu>=base['cpu.stat']['usage_usec'],'peak or CPU rollback')
    for name in ('memory.events','pids.events'):
        need(base[name].keys()==observed[name].keys() and
             all(v>=base[name][k] for k,v in observed[name].items()),'counter change')
    for name,k in [('memory.events','oom'),('memory.events','oom_kill'),('pids.events','max')]:
        need(base[name][k]==0 and type(parent_delta[k]) is int and observed[name][k]==parent_delta[k],'event mismatch')
    need(docker_oom is (observed['memory.events']['oom_kill']>0),'OOM disagreement')
    return dict(consistent=True,production_eligible=False,terminal='INCONCLUSIVE')

def exit_verdict(start,final,span,docker_oom):
    """Recompute the same pre-deletion check during collection and replay."""
    initial=start['entries']
    delta={k:span[f][k] for f,k in
           [('memory.events','oom'),('memory.events','oom_kill'),('pids.events','max')]}
    return validate(start,final,last_peak=number(initial[4][2]),
                    last_cpu=parse('cpu.stat',initial[5][2])['usage_usec'],
                    parent_delta=delta,docker_oom=docker_oom)

def counters(trace):
    """Preserve the kernel file name. Both memory and PID controllers use 'max'."""
    result={}
    need(tuple(e[0] for e in trace['entries'])==ORDER,'read order')
    for name,_,raw,_ in trace['entries']:
        if name in ('memory.events','pids.events'):
            values=parse(name,raw)
            need(result.setdefault(name,values)==values,'counter drift')
    return result

def admission_events(start):
    initial=counters(start)
    need(not any(n for file in initial.values() for n in file.values()),'pre-release event')
    return initial

def event_span(start,final,parent_before,parent_after):
    """Only for a dedicated synthetic scope with one child and no other load."""
    initial=admission_events(start)
    terminal=counters(final)
    need(initial.keys()==terminal.keys()==parent_before.keys()==parent_after.keys(),'controller inventory')
    result={}
    for name,values in initial.items():
        before,after=parent_before[name],parent_after[name]
        need(values.keys()==terminal[name].keys()==before.keys()==after.keys(),'event inventory')
        need(all(type(n) is int and 0<=n<2**64 for n in (*before.values(),*after.values())),'parent encoding')
        delta={k:after[k]-before[k] for k in values}
        need(delta==terminal[name],'parent disagreement '+name)
        result[name]=delta
    return result

def before_start(scope,cid):
    """Read host counters with runc init still blocked, before delegating start."""
    from journal import status
    root=scope/cid
    state=status(root)
    from lineage import live,relation
    def membership():
        ids=[int(x) for x in (root/'cgroup.procs').read_text().split()]
        need(len(ids)==1 and ids[0]>1,'init process count')
        pid=ids[0]
        with live(pid) as proc:
            tasks=sorted(int(x) for x in (root/'cgroup.threads').read_text().split())
            need(tasks==sorted(int(x.name) for x in (proc/'task').iterdir()) and pid in tasks,'init threads')
            need((proc/'cgroup').read_text().strip()=='0::/'+scope.relative_to('/sys/fs/cgroup').as_posix()+'/'+cid,'init cgroup')
            return dict(pid=pid,threads=tasks,birth=relation(proc)[1])
    init=membership()
    trace={}
    sample(root,trace,mirror=True)
    need(init==membership(),'init changed')
    need(state==status(root) and state[1]==trace['group'],'prestart identity')
    return dict(parent=state[0],snapshot=trace,init=init,peaks=charged_pair(root))

def check_start(opening,start,entered,baseline,previous,pid,birth):
    early=opening['snapshot']
    need(entered<early['begin']<early['end']<start['begin'],'prestart clock')
    need(early['group']==start['group'] and
         [e[:2] for e in early['entries']]==[e[:2] for e in start['entries']],'prestart file')
    admission_events(early)
    admission_events(start)
    init=opening['init']
    tasks=init['threads']
    need(init['pid']==pid and init['birth']==birth and pid>1 and birth>0 and pid in tasks
         and tasks==sorted(set(tasks)) and all(type(x) is int and x>1 for x in tasks)
         and 1<=len(tasks)<=128,'init identity')
    for trace in (early,start):
        for name,_,raw,_ in trace['entries']:
            if name=='pids.current':need(parse(name,raw)==(len(tasks) if trace is early else 1),'prestart PID')
            if name=='cgroup.events':
                state=parse(name,raw)
                need(state['populated']==1 and state['frozen']==0,'prestart membership')
    need(parse('memory.peak',early['entries'][4][2])<=parse('memory.peak',start['entries'][4][2])
         and cpu_progress(parse('cpu.stat',early['entries'][5][2]),parse('cpu.stat',start['entries'][5][2])),
         'prestart rollback')
    if previous is None:
        need(baseline==counters(early),'dirty initial scope')
    else:
        need(previous['parent']==opening['parent'] and previous['counts']==baseline,'between cases')

def retained_files(trace):
    ids={}
    for name,ident,_,_ in trace['entries']:
        need(ids.setdefault(name,ident)==ident,'retained file replacement')
    keys={tuple(i) for i in ids.values()}
    need(len(keys)==len(ids) and tuple(trace['group']) not in keys,'retained file alias')
    return keys|{tuple(trace['group'])}


def retained(trace):
    """A kernel-created virtual file inventory on an empty, dedicated host cgroup."""
    need(tuple(e[0] for e in trace['entries'])==ORDER,'retained inventory')
    vals={}
    last=trace['begin']
    for name,ident,raw,t in trace['entries']:
        need(last<=t<=trace['end'] and ident[0]==trace['group'][0],'retained read')
        last=t
        value=parse(name,raw)
        need(vals.setdefault(name,value)==value,'retained drift')
    need(vals['pids.current']==0 and vals['cgroup.events']['populated']==0
         and vals['cgroup.events']['frozen']==0,'retained populated')
    return vals

def retained_check(initial,after,tail,span):
    need(initial['group']==after['group']!=tail['group'] and initial['end']<tail['begin']
         <tail['end']<after['begin'],'retained order')
    need([e[:2] for e in initial['entries']]==[e[:2] for e in after['entries']],'retained replacement')
    start,end,leaf=map(retained,(initial,after,tail))
    need(retained_files(after).isdisjoint(retained_files(tail)),'retained scope alias')
    for name in ('memory.events','pids.events'):
        need(not any(start[name].values()) and start[name].keys()==span[name].keys()
             and end[name]==span[name]==leaf[name],'retained events')
    for k in ('usage_usec','user_usec','system_usec'):
        need(start['cpu.stat'][k]==0,'retained initial CPU')
    need(start['memory.peak']==0 and end['memory.peak']>=leaf['memory.peak']>0,'retained peak')
    need(end['cpu.stat']['usage_usec']>=leaf['cpu.stat']['usage_usec']>0,'retained CPU')
    return dict(peak_bytes=end['memory.peak'],cpu_usec=end['cpu.stat']['usage_usec'],
                cpu_difference=end['cpu.stat']['usage_usec']-leaf['cpu.stat']['usage_usec'],
                peak_difference=end['memory.peak']-leaf['memory.peak'],
                production_eligible=False,terminal='INCONCLUSIVE')

def peak_pair(root):
    """Bracket the two charge domains. Never subtract one from a limit."""
    from journal import status
    result=dict(begin=time.monotonic_ns(),groups=status(root),reads=[])
    for directory in (root.parent,root,root,root.parent):
        scope=os.open(directory,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
        try:
            for name in ('memory.current','memory.peak'):
                fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=scope)
                try:
                    raw=os.read(fd,64)
                    need(0<len(raw)<64 and raw.endswith(b'\n'),'peak encoding')
                    result['reads'].append([identity(scope),identity(fd),name,number(raw[:-1].decode('ascii')),time.monotonic_ns()])
                finally:os.close(fd)
        finally:os.close(scope)
    need(result['groups']==status(root),'peak scope')
    result['end']=time.monotonic_ns()
    return result

def peak_chain(groups,traces,after):
    need(len(traces)==3,'peak points')
    files={}
    previous=[0,0]
    last=0
    points=[]
    for trace in traces:
        need(trace['groups']==groups and len(trace['reads'])==8 and last<trace['begin'],'peak binding')
        last=trace['begin']
        values=[[],[]]
        for i,(group,ident,name,n,t) in enumerate(trace['reads']):
            index=int(2<=i<6)
            need(group==groups[index] and name==('memory.current','memory.peak')[i%2]
                 and files.setdefault((index,name),ident)==ident and ident[0]==group[0],'peak file')
            need(last<=t<=trace['end'] and type(n) is int and n>=0,'peak time')
            last=t
            if name=='memory.peak':values[index].append(n)
        need(all(lo<=a<=b for lo,(a,b) in zip(previous,values)),'peak rollback')
        previous=[p[-1] for p in values]
        points.append(values)
        last=trace['end']
    need(len(set(map(tuple,files.values())))==4 and last<after['begin']
         and after['group']==groups[0] and after['entries'][4][1]==files[0,'memory.peak']
         and int(after['entries'][4][2])>=previous[0],'peak closure')
    return points

def bound_peaks(groups, traces, after, snapshots, released, tail):
    """Tie each interleaved read to the leaf snapshot in the same lifecycle phase."""
    points=peak_chain(groups,traces,after)
    need(len(snapshots)==3 and groups[0]!=groups[1],'peak phases')
    limits=(snapshots[1]['begin'],released,tail['begin'])
    need(type(released) is int and released<snapshots[2]['begin'] and
         tail['end']<after['begin'],'peak lifetime')
    previous=0
    for trace,ref,limit in zip(traces,snapshots,limits):
        need(ref['end']<trace['begin']<trace['end']<limit,'peak phase')
        name,file,raw,_=ref['entries'][4]
        need(ref['group']==groups[1] and name=='memory.peak' and
             file==trace['reads'][3][1],'peak leaf identity')
        need(previous<=number(raw)<=trace['reads'][3][3],'leaf regression')
        for current,peak in zip(trace['reads'][::2],trace['reads'][1::2]):
            need(current[3]<=peak[3],'current exceeds peak')
        previous=trace['reads'][5][3]
    need(tail['group']==groups[1] and tail['entries'][4][:2]==[name,file] and
         number(tail['entries'][4][2])>=previous,'peak tail')
    return points

def charge_point(root):
    """Host-only v2 accounting. Local statistics are not a historical peak."""
    scope=os.open(root,os.O_RDONLY|os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        record=dict(group=identity(scope),begin=time.monotonic_ns(),reads=[])
        for name in ('memory.current','memory.peak','cgroup.stat','memory.stat.local','memory.stat',
                     'memory.current','memory.peak'):
            try:
                fd=os.open(name,os.O_RDONLY|os.O_NOFOLLOW,dir_fd=scope)
            except FileNotFoundError:
                if name!='memory.stat.local':raise
                record['reads'].append([name,None,None,time.monotonic_ns()])
                continue
            try:
                raw=os.pread(fd,16384,0)
                need(0<len(raw)<16384 and raw.endswith(b'\n'),'charge length')
                record['reads'].append([name,identity(fd),raw.decode('ascii'),time.monotonic_ns()])
            finally:os.close(fd)
        record['end']=time.monotonic_ns()
        return record
    finally:os.close(scope)

def charged_pair(root):
    from journal import status
    point=peak_pair(root)
    point['charge']=[charge_point(root.parent),charge_point(root)]
    need(point['groups']==status(root),'charge scope')
    point['end']=time.monotonic_ns()
    return point

def charge_review(point,group,start,stop,files):
    need(point['group']==group and start<point['begin']<point['end']<stop,'charge window')
    expected=['memory.current','memory.peak','cgroup.stat','memory.stat.local','memory.stat',
              'memory.current','memory.peak']
    need([e[0] for e in point['reads']]==expected,'charge coverage')
    last=point['begin']
    values={}
    for name,ident,raw,t in point['reads']:
        need(type(t) is int and last<=t<=point['end'],'charge time')
        last=t
        need(files.setdefault(name,ident)==ident,'charge replacement')
        if ident is None:
            need(raw is None and name=='memory.stat.local','charge missing')
            values[name]=None
            continue
        need(ident[0]==group[0] and ident!=group and raw.endswith('\n'),'charge identity')
        if name in ('memory.current','memory.peak'):
            values.setdefault(name,[]).append(number(raw[:-1]))
        else:
            fields={}
            for line in raw.splitlines():
                k,v=line.split()
                need(k not in fields and re.fullmatch('-?[0-9]+',v),'charge field')
                fields[k]=int(v)
            required={'nr_descendants','nr_dying_descendants'} if name=='cgroup.stat' else {'anon','file','kernel'}
            need(required<=fields.keys(),'charge fields')
            values[name]=fields
    ids=[tuple(i) for i in files.values() if i is not None]
    need(len(ids)==len(set(ids)),'charge alias')
    lo,hi=values['memory.peak']
    need(lo<=hi and all(c<=p for c,p in zip(values['memory.current'],[lo,hi])),'charge rollback')
    return values

def charge_history(row,opening,entry):
    parent,leaf=row['empty_before']['group'],row['start']['group']
    files=[{},{}]
    output={}
    for k in ('before','after'):
        if k=='before':
            start,stop=row['empty_before']['end'],opening['snapshot']['begin']
        else:
            start,stop=row['empty_after']['end'],row['closed']['at']
        output[k]=charge_review(row['charge_'+k],parent,start,stop,files[0])
    for k,pair in [('init',opening['peaks']),('release',row['peaks']),('delete',entry['peaks'])]:
        a,b=pair['charge']
        parent_point=charge_review(a,parent,pair['reads'][-1][-1],b['begin'],files[0])
        leaf_point=charge_review(b,leaf,a['end'],pair['end'],files[1])
        for i,point in enumerate((parent_point,leaf_point)):
            for off in (0,1):
                read=pair['reads'][(6 if i==0 else 4)+off]
                need(read[1]==files[i][read[2]],'charge file')
            need(point['memory.peak'][0]>=read[3],'charge peak')
        output[k]=[parent_point,leaf_point]
    check_controller_ids((row['empty_before'],row['start']),files)
    check_intervals(output,row['start'],entry['snapshot'],row['peaks'],entry['peaks'])
    return output

def check_controller_ids(traces,files):
    # Both readers observe one kernfs namespace. Only the same controller
    # file of the same scope may reuse an identity across the two channels.
    owners={}
    for trace,inventory in zip(traces,files,strict=True):
        group=trace['group']
        def bind(name,ident):
            need(type(ident) is list and len(ident)==2 and
                 all(type(n) is int and n>0 for n in ident),'controller identity format')
            role=(tuple(group),name)
            need(owners.setdefault(tuple(ident),role)==role,'controller identity collision')
        bind('.',group)
        for name,ident,*_ in trace['entries']:
            bind(name,ident)
        for name,ident in inventory.items():
            if ident is not None:
                bind(name,ident)

def check_intervals(history,start,final,release_pair,delete_pair):
    # The auxiliary reads follow the interleaved peak reads in each phase.
    # Their high-water marks must also survive into the next observation.
    for phase,snapshot,pair in [('init',start,release_pair),('release',final,delete_pair)]:
        parent,leaf=history[phase]
        need(parent['memory.peak'][-1]<=pair['reads'][1][3],'parent peak lost between phases')
        need(leaf['memory.peak'][-1]<=number(snapshot['entries'][4][2]),'leaf peak lost between phases')

def check_teardown(history,parent_peak,leaf_peak):
    """Exclusive parent only. Dying groups are not evidence of live tasks."""
    def topology(point,live,maximum):
        stat=point['cgroup.stat']
        n,d=stat['nr_descendants'],stat['nr_dying_descendants']
        need(type(n) is int and n==live,'unexpected live descendants')
        need(type(d) is int and 0<=d<=maximum,'unexpected dying descendants')
        # The approved host exposes per-controller teardown counts. Do not
        # infer a zero from the aggregate or accept an inconsistent snapshot.
        for controller in ('memory','cpu','pids'):
            pending=stat.get('nr_dying_subsys_'+controller)
            need(type(pending) is int and 0<=pending<=d,'controller teardown evidence')
        return d
    topology(history['before'],0,0)
    need(history['before']['memory.peak']==[0,0],'preexisting peak')
    for stage in ('init','release','delete'):
        parent,leaf=history[stage]
        topology(parent,1,0)
        topology(leaf,0,0)
    pending=topology(history['after'],0,1)
    for point,peak in zip(history['delete'],(parent_peak,leaf_peak)):
        need(point['memory.peak'][-1]<=peak,'tail peak rollback')
    need(history['after']['memory.peak']==[parent_peak,parent_peak],'post-retention peak drift')
    return pending
