"""One synthetic mechanism trial, private daemon only. No production API."""
import re,hashlib,os,sys,time,subprocess as sp,json,signal,ast,shutil,tempfile
from pathlib import Path
base=Path(__file__).resolve().parent
sys.path.insert(0,str(base))
from journal import replay,digest,status
from lineage import parent_of,live,relation
import layout
from private import supervise,observe_peer,cleanup_pin,bundle
from snapshot import sample,exit_verdict,need,parse,admission_events,event_span,check_start
out=base/'out'
driver='cgroupfs'
def scope_name():return layout.parent(base,driver)
def docker_parent():return scope_name() if driver=='systemd' else '/'+scope_name()
sock='unix://'+str(base/'runtime/d.sock')
docker=['/usr/bin/docker','--host',sock]
def cmd(*args,timeout=8):
    return sp.check_output([*docker,*args],timeout=timeout,text=True).strip()
def save(file,obj):
    with (out/file).open('x') as f:json.dump(obj,f)
def parent_counts(root):
    return {k:parse(k,(root/k).read_text().strip()) for k in ('memory.events','pids.events')}
def host_pins(cid):
    raw=(out/(cid+'.start')).read_bytes()
    start=json.loads(raw)
    args=start['args']
    need(args[-2:]==['start',cid] and args.count('--root')==1,'runtime start')
    prefix=args[:-2]
    root=Path(prefix[prefix.index('--root')+1])
    need(root.is_absolute() and '..' not in root.parts and root.name==base.name,'runtime namespace')
    need(prefix==['--root',str(base/'runtime/exec/runtime-runc'/base.name),'--log',
                  str(bundle(base,cid)/'log.json'),'--log-format','json']+(['--systemd-cgroup'] if driver=='systemd' else []),'private runtime paths')
    return dict(json.loads((out/'host-pins').read_bytes()),start_sha=hashlib.sha256(raw).hexdigest(),start_record=start,prefix=prefix,cleanup_sha=cleanup_pin(base,cid))

QUEUE={'/dev/mqueue':'ro,nosuid,nodev,noexec,size=4096'}

def host_contract(host,user,scope,*,anchor=False,root=None,readonly=False,network="none"):
    """Only the closed synthetic bridge or no network."""
    need(user=='65534:65534','fixture user')
    need(network=='none' or (not anchor and root is not None and re.fullmatch('fixture26-[a-f0-9]{32}',network)),'network scope')
    fields=dict(NetworkMode=network,IpcMode='none',CgroupnsMode='private',PidMode='',
                Privileged=False,ReadonlyRootfs=True,PublishAllPorts=False,AutoRemove=False,
                Runtime='evidence',CapDrop=['ALL'],SecurityOpt=['no-new-privileges'],
                NanoCpus=2000000000,Memory=4294967296,MemorySwap=4294967296,PidsLimit=128,
                CgroupParent=scope if driver=='systemd' else '/'+scope,RestartPolicy={'Name':'no','MaximumRetryCount':0})
    if anchor:
        fields.update(Runtime='runc',NanoCpus=100000000,Memory=67108864,MemorySwap=67108864,PidsLimit=8)
    for key,value in fields.items():
        need(type(host.get(key)) is type(value) and host[key]==value,'fixture '+key)
    for key in ('Binds','VolumesFrom','CapAdd','GroupAdd','Devices','DeviceRequests','DeviceCgroupRules',
                'PortBindings','Dns','DnsOptions','DnsSearch','ExtraHosts','Links','Tmpfs','Mounts'):
        if key=='Dns' and network!='none':
            need(host[key]==['127.0.0.1'],'closed dns')
        elif key=='Tmpfs' and root is not None:
            need(not anchor and host.get(key)==QUEUE,'fixture read-only queue')
        elif key=='Binds' and root is not None:
            from diskprobe import bindings
            need(not anchor and sorted(host[key])==sorted(bindings(root,readonly,network)),'fixture Binds')
        else:need(host.get(key) in (None,[],{}),'fixture '+key)

def inspect_fixture(info,cid,image,env,running,*,scope=None,anchor=False,root=None,readonly=False,network="none"):
    state=info['State']
    need(info['Id']==cid and info['Image']==image and state['Running'] is running and
         state['Status']==('running' if running else 'created'),'fixture identity')
    host_contract(info['HostConfig'],info['Config']['User'],scope or (scope_name() if driver=='systemd' else base.name),anchor=anchor,root=root,readonly=readonly,network=network)
    if root is None:need(info['Mounts']==[],'fixture mounts')
    else:
        from diskprobe import check_mounts
        check_mounts(info,root,readonly,network)
        need(info['Config']['WorkingDir']=='/tmp','fixture workdir')
    actual=info['Config']['Env']
    # Docker merges explicit overrides with the inherited image environment.
    # Match the complete multiset, preserving raw order for later comparison.
    need(sorted(actual)==sorted(env) and len({v.split('=',1)[0] for v in actual})==len(actual),'fixture environment')
    return dict(state=state['Status'],mounts=info['Mounts'],
                env_keys=[v.split('=',1)[0] for v in actual],
                env_sha256=hashlib.sha256(json.dumps(actual).encode()).hexdigest())

from contextvars import ContextVar
_cold_observers=ContextVar('closed_cold_observers',default=None)

def record_output(row,stdout,stderr,code):
    import base64
    row['attached']=code
    for name,value in [('stdout',stdout),('stderr',stderr)]:
        try:
            row[name]=value.decode()
        except UnicodeDecodeError:
            row[name+'_b64']=base64.b64encode(value).decode()
            row['monitor_error']='invalid UTF-8 stream'

def assess_exit(row,final,control):
    """Save counters before rejecting abnormal exits. Never commit a failed stage."""
    name=row['stage']
    state=row['state']
    try:
        span=row['event_span']=event_span(row['start'],final,row['baseline'],row['end'])
        verdict=exit_verdict(row['start'],final,span,state['OOMKilled'])
        if control:
            from deadline import verify
            verify(row)
        elif row.get('timeout'):
            raise TimeoutError('stage deadline exceeded')
        need(not row.get('monitor_error'),'stream evidence')
        need(state['Status']=='exited' and state['Running'] is False and state['Pid']==0 and not state['Error'] and
             state['ExitCode']==row['attached']==(137 if name in ('oom','exit137','forced_stop','deadline_control') else 0)
             and state['OOMKilled'] is (name=='oom'),'runtime')
        if name=='short':need(row['stdout'].strip()=='started','payload')
        if name=='pids':need(row['stdout'].strip()=='limit 127','pid payload')
        need((span['pids.events']['max']>0)==(name=='pids'),'PID control')
    except Exception as error:
        row['interrupted']=dict(error=type(error).__name__,reason=str(error),
                                production_eligible=False,terminal='INCONCLUSIVE')
        raise
    row['verdict']=verdict

def trial(name,script,image,child,expected,barrier,env,previous,anchor,root,volume,plan=None,*,schedule=None,link=None,readers=None):
    if _cold_observers.get() is not None:
        need(schedule is not None and readers is None and sys.argv[3:]==['--cold-nine'],'cold observer scope')
        readers=_cold_observers.get()
    if name=='oom':
        free=int(next(x for x in Path('/proc/meminfo').read_text().splitlines() if x.startswith('MemAvailable:')).split()[1])
        need(free>=7*1024**2,'host reserve')
    import diskprobe
    readonly=name in ('short','import_smoke_test')
    import closed
    online=name in closed.ONLINE
    if link is not None:
        from cold_link import PrivateLink
        need(online and schedule is not None and type(link) is PrivateLink
             and link.schedule is schedule and link.root==root and link.cmd is cmd
             and link.env==sorted(env) and 'bridge' not in volume,'private link scope')
    network=(link.name if link is not None else volume['bridge']['name']) if online else 'none'
    extra=closed.ENV if online else diskprobe.OFFLINE
    env=[*env,'HOME=/tmp','TMPDIR=/tmp',*extra]
    if schedule is not None:
        from cold_schedule import ORDER
        need(plan is None and (name in ORDER[:4] or online and link is not None or name in ORDER[6:]),
             'unsupported scheduled stage')
        if name in ORDER[6:]:
            from cold_tail import admit
            admit(root,schedule,name)
    row,receipt=diskprobe.reserve(volume,name,image,schedule=schedule,script=script)
    if name=='oom':row['host_available_kib']=free
    if link is not None:link.begin(row)
    elif online:closed.begin(cmd,root,row,volume['bridge'])
    row['disk_before']=diskprobe.point(root,volume)
    unit=layout.stage_name(row['execution_id'])
    relative=scope_name()+'/'+unit
    cid=cmd('create','--runtime=evidence','--cgroup-parent=/'+relative,'--platform=linux/amd64',
        '--network='+network,*(['--dns=127.0.0.1'] if online else []),'--read-only','--ipc=none','--user=65534:65534','--cap-drop=ALL',
        '--security-opt=no-new-privileges','--memory=4g','--memory-swap=4g','--pids-limit=128','--cpus=2',
        '--env=HOME=/tmp','--env=TMPDIR=/tmp','--workdir=/tmp',
        *['--env='+v for v in extra],
        *['--volume='+b for b in diskprobe.bindings(root,readonly,network)],*diskprobe.launch(image,script))
    row['id']=receipt['container']=cid
    attach=None
    allocated=None
    try:
        path=layout.bind(base,cid,row['execution_id'])
        group=path.parent
        outer=group.parent
        row['outer_before']=close_scope(group,status(group)[0],parent_counts(outer),anchor,image)
        if previous is not None:
            need(all(previous[k]==row['outer_before'][k] for k in ('parent','counts')),'outer drift')
        else:need(not any(n for counters in row['outer_before']['counts'].values() for n in counters.values()),'outer pressure')
        group.mkdir()
        allocated=status(group)
        row['allocation']=allocated
        sample(group,row.setdefault('empty_before',{}))
        from snapshot import charge_point
        row["charge_before"]=charge_point(group)
        need(allocated[1]==row['empty_before']['group'],'stage replaced')
        row['anchor_before']=anchor_state(anchor,image)
        need(row['anchor_before']==json.loads((out/'anchor').read_bytes()),'anchor before')
        created=json.loads(cmd('inspect',cid))[0]
        row['command']=diskprobe.attest(created,image,script)
        row['created']=inspect_fixture(created,cid,image,env,False,scope=relative,root=root,readonly=readonly,network=network)
        pins_trace=row['peer']={}
        with observe_peer(base,child,expected,0,0,pins_trace) as local:
            (base/'expected').write_text(cid)
            attach=sp.Popen([*docker,'start','-ai',cid],stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE)
            for i in range(80):
                info=json.loads(cmd('inspect',cid))[0]
                if info['State']['Running']:break
                need(attach.poll() is None,'attach failure')
                time.sleep(.03)
            need(diskprobe.attest(info,image,script)==row['command'],'command changed')
            row['running']=inspect_fixture(info,cid,image,env,True,scope=relative,root=root,readonly=readonly,network=network)
            need(row['created']['env_sha256']==row['running']['env_sha256'],'fixture environment changed')
            pid=info['State']['Pid']
            need(pid>1 and info['Id']==cid and info['Image']==image,'identity')
            row.update(pid=pid,host=info['HostConfig'],user=info['Config']['User'])
            need(layout.measured(base,cid)==path,'stage path')
            row['membership']=Path('/proc',str(pid),'cgroup').read_text().strip()
            need(row['membership']=='0::/'+relative+'/'+path.name,'membership')
            row['limits']={k:(path/k).read_text().strip() for k in ['cpu.max','pids.max','memory.max','memory.swap.max']}
            need(list(row['limits'].values())==['200000 100000','128','4294967296','0'],'limits')
            if online:
                row['container']=cid
                row['proxy_during']=link.observe(row,info) if link is not None else closed.snap(cmd,row,root,info)
                row['routes']=Path('/proc',str(pid),'net/route').read_text()
                routes=[line.split() for line in row['routes'].splitlines()[1:]]
                need(len(routes)==1 and routes[0][1:3]==['00001EAC','00000000'] and routes[0][7]=='00FFFFFF','target routes')
            row['namespace']=diskprobe.namespace(cmd,cid,root,volume,row,readonly,network)
            row['disk_release']=diskprobe.point(root,volume)
            row['baseline']=parent_counts(path.parent)
            sample(path,row.setdefault('start',{}),mirror=True)
            from snapshot import charged_pair,bound_peaks
            row['peaks']=charged_pair(path)
            row['initial_events']=admission_events(row['start'])
            pins=host_pins(cid)
            row['start_sha']=pins['start_sha']
            first=pins['start_record']
            opening=first['opening']
            with live(pid) as proc:
                row['birth']=relation(proc)[1]
                check_start(opening,row['start'],first['entered'],row['baseline'],None,pid,row['birth'])
            need(status(path)==[opening['parent'],row['start']['group']],'scope changed before release')
            parent=row['parent']=parent_of(pid,cid)
            need(all(parent[k]==pins[k] for k in ('exe','sha')),'unexpected shim')
            pins['parent']=parent
            row['anchor_release']=anchor_state(anchor,image)
            need(status(group)==allocated and allocated[1]==opening['parent']
                 and [p.name for p in group.iterdir() if p.is_dir()]==[cid],'exclusive scope')
            verify_pair(row['anchor_before'],row['anchor_release'],
                dict(opening,parent=allocated[0]),unit,sorted(p.name for p in outer.iterdir() if p.is_dir()))
            need(parent_counts(outer)==row['outer_before']['counts'],'outer drift')
            if readers is not None:
                from stage_probe import arm
                observer=arm(readers,out,row,path)
                need(status(path)==[opening['parent'],row['start']['group']] and
                     parent_counts(outer)==row['outer_before']['counts'],'post-arm drift')
            barrier(name+':release')
            local('release')
            if readers is not None:need(observer.poll() is None,'observer lost')
            control=name=='deadline_control'
            if schedule is not None and readers is not None:
                from cell_window import release_payload
                seconds=release_payload(readers.cold_start_ns,row,attach.stdin)
            else:
                seconds=180 if isinstance(script,list) or control or sys.argv[3:]==['--closed-pressure'] else 14
                row['released']=time.monotonic_ns()
                attach.stdin.write(b'G');attach.stdin.flush()
            if name=='forced_stop':
                time.sleep(.2)
                stop=row['forced_signal']=dict(container=cid,signal='KILL',begin=time.monotonic_ns())
                stop['ack']=cmd('kill','--signal=KILL',cid)
                stop['end']=time.monotonic_ns()
                need(stop['ack']==cid,'kill acknowledgement')
            stdout,stderr=diskprobe.wait_attached(attach,row,cmd,seconds)
            record_output(row,stdout,stderr,attach.returncode)
            state=row['state']=json.loads(cmd('inspect',cid))[0]['State']
            row['checked']=time.monotonic_ns()
            row['end']=parent_counts(path.parent)
        pins['peer']=pins_trace
        event,row['journal']=replay(out,cid,row['start']['group'],row['released'],row['checked'],pins)
        need(event['before'][0]==opening['parent'],'scope changed at exit')
        final=event['snapshot']
        need(row['released']<event['entered']<=final['begin']<final['end']<row['checked'],'order')
        assess_exit(row,final,control)
        print(name,'readback consistent',flush=True)
    finally:
        try:
            cmd('rm','-f',cid)
            if attach and attach.poll() is None:attach.wait(timeout=3)
            row['removed']=not cmd('ps','-aq','--filter','id='+cid)
            need(row['removed'],'residual')
            receipt['removed']=True
            if 'interrupted' in row:
                # Preserve free space even if strict output inventory later fails.
                diskprobe.abort_space(root,volume,row)
            if 'event_span' in row:
                span=row['event_span']
                from snapshot import retained_check
                row['inner_closed']=close_scope(path,opening['parent'],row['end'])
                sample(group,row.setdefault('empty_after',{}))
                row["charge_after"]=charge_point(group)
                tail=json.loads((out/cid/'1/result').read_bytes())['tail']
                row['retained']=retained_check(row['empty_before'],row['empty_after'],tail,span)
                row['peak_points']=bound_peaks([allocated[1],row['start']['group']],
                    [opening['peaks'],row['peaks'],event["peaks"]],row["empty_after"],
                    [opening["snapshot"],row["start"],final],row["released"],tail)
                row['outer_after']=parent_counts(outer)
                for k,fields in span.items():
                    need({n:v-row['outer_before']['counts'][k][n] for n,v in row['outer_after'][k].items()}==fields,'outer events')
                if 'interrupted' in row and 'stdout' in row and 'stderr' in row:
                    from receipt_diagnostics import aborted
                    row['abort_diagnostic']=aborted(row)
            if online and 'verdict' in row:
                if link is not None:link.finish(row)
                else:closed.finish(cmd,root,row,volume['bridge'],plan,volume)
            if schedule is not None and name in ORDER[6:] and 'verdict' in row:
                from cold_tail import confirm
                confirm(root,schedule,row)
            elif isinstance(script,list) and 'verdict' in row:
                from offline_plan import site
                if name=='build_and_installation':
                    volume['installed']=site(root,plan)
                elif 'installed' in volume:
                    need(site(root,plan)==volume['installed'],'installed site changed')
            row['disk_after']=diskprobe.point(root,volume)
            if 'event_span' in row:
                row['anchor_final']=anchor_state(anchor,image)
                need(row['anchor_final']==row['anchor_before'],'anchor final')
        finally:
            try:
                if allocated is not None:
                    need(status(group)==allocated and not any(p.is_dir() for p in group.iterdir()),'stage residual')
                    group.rmdir()
                    row['group_removed']=not group.exists()
                    need(row['group_removed'],'stage residual')
                    if 'outer_after' in row:
                        row['closed']=close_scope(group,allocated[0],row['outer_after'],anchor,image)
            finally:save(name+'.json',row)
    return json.dumps(row).encode()

def cold_prefix(schedule,root,child,expected,barrier,env,anchor,retained):
    """Private synthetic volume only. Stop before enabling either network client."""
    from cold_schedule import ORDER
    from offline_plan import provision,verify_inputs
    from cold_target import NAME,build
    import base64,diskprobe
    volume=schedule.volume
    image=schedule.head['image']
    schedule.verify(volume,image)
    need(not retained and not schedule.cursor and 'prefix_attempt' not in volume
         and volume.get('synthetic') is True and volume.get('production_eligible') is False
         and not volume.get('inputs') and not any(k in volume for k in
             ('installed','downloads','report_sha','cold_outputs','cold_seal','bridge')),
         'used prefix volume')
    attempt=volume['prefix_attempt']=dict(schedule=schedule.pin,status='incomplete')
    diskprobe.point(root,volume)
    verify_inputs(root,{})
    raw=build()
    inputs=provision(root,dict(files={NAME:base64.b64encode(raw).decode()}))
    need(inputs=={'cache/'+NAME:hashlib.sha256(raw).hexdigest()},'consumer identity')
    volume['inputs']=inputs
    previous=None
    for name in ORDER[:4]:
        schedule.verify(volume,image)
        verify_inputs(root,inputs)
        barrier(name+':create')
        payload=trial(name,schedule.argv[name][1:],image,child,expected,barrier,env,
                      previous,anchor,root,volume,schedule=schedule)
        retained[name]=payload
        previous=schedule.retire(payload,lambda key:(out/key).read_bytes())
        barrier(name+':removed')
    schedule.verify(volume,image)
    verify_inputs(root,inputs)
    need(schedule.cursor==4 and all((out/(name+'.json')).read_bytes()==payload
         for name,payload in retained.items()),'prefix retention')
    attempt['status']='retired'
    return previous


def cold_clients(link,upstream,upstream_id,child,expected,barrier,env,anchor,retained,collect,remove):
    """Requires two already admitted synthetic daemons. Emergency cleanup stays with their owner."""
    from cold_schedule import ORDER
    schedule=link.schedule
    volume=schedule.volume
    def check_receipts(count):
        need(list(retained)==ORDER[:count] and len(schedule.retired)==count and
             all((out/(stage+'.json')).read_bytes()==payload and
                 hashlib.sha256(payload).hexdigest()==schedule.retired[i][1]
                 for i,(stage,payload) in enumerate(retained.items())),'retained stage drift')
    def execute(name,script):
        check_receipts(schedule.cursor)
        barrier(name+':create')
        retained[name]=trial(name,script,schedule.head['image'],child,expected,barrier,env,
                            schedule.retired[-1][2],anchor,link.root,volume,schedule=schedule,link=link)
        schedule.retire(retained[name],lambda key:(out/key).read_bytes())
        barrier(name+':removed')
        check_receipts(schedule.cursor)
    check_receipts(4)
    schedule.run_pair(link.windows,[cmd,upstream],[link.proxy,upstream_id],execute,collect,remove)
    check_receipts(6)
    return schedule.retired[-1][2]


def cold_completion(schedule,root,child,expected,barrier,env,anchor,retained):
    """Only the fixed synthetic consumer, offline. One byte probe and three final stages."""
    from cold_schedule import ORDER
    volume,image=schedule.volume,schedule.head['image']
    def check():
        schedule.verify(volume,image)
        need(list(retained)==ORDER[:schedule.cursor] and
             all((out/(k+'.json')).read_bytes()==v and hashlib.sha256(v).hexdigest()==schedule.retired[i][1]
                 for i,(k,v) in enumerate(retained.items())),'tail receipt drift')
    check()
    need(schedule.cursor==6 and 'tail_attempt' not in volume,'tail order')
    attempt=volume['tail_attempt']=dict(schedule=schedule.pin,status='incomplete')
    for name in ORDER[6:]:
        barrier(name+':create')
        retained[name]=trial(name,schedule.argv[name][1:],image,child,expected,barrier,env,
                             schedule.retired[-1][2],anchor,root,volume,schedule=schedule)
        schedule.retire(retained[name],lambda key:(out/key).read_bytes())
        barrier(name+':removed')
        check()
    schedule.handoff.check()
    attempt.update(status='retired',site_sha256=json.loads(retained[ORDER[-1]])['site_sha256'],
                   synthetic=True,production_eligible=False)
    return schedule.retired[-1][2]


def verify_pair(before,current,opening,cid,children):
    need(before==current,'anchor changed')
    anchor=current['id']
    need(anchor!=cid and children==sorted([anchor,cid]),'sibling inventory')
    parent,group=current['group']
    target=opening['snapshot']['group']
    need(parent==opening['parent'] and parent[0]==group[0]==target[0]
         and len({parent[1],group[1],target[1]})==3,'scope collision')
    need(current['pid']!=opening['init']['pid'],'process collision')

def anchor_program():
    source=base/'anchor_ready.py'
    if not source.exists():source=base/'host/candidate26/anchor_ready.py'
    tree=ast.parse(source.read_text())
    values={n.targets[0].id:ast.literal_eval(n.value) for n in tree.body
            if isinstance(n,ast.Assign) and n.targets[0].id in ('PROGRAM','MARKER')}
    need(values==dict(MARKER='anchor-ready-v1',
         PROGRAM="import time;print('anchor-ready-v1',flush=True);time.sleep(240)"),'anchor source')
    if _cold_observers.get() is not None:
        from cell_window import ANCHOR_CMD
        return ANCHOR_CMD[-1]
    return values['PROGRAM']

def anchor_state(cid,image):
    info=json.loads(cmd('inspect',cid))[0]
    path=layout.target(base,cid)
    pid=info['State']['Pid']
    host_contract(info['HostConfig'],info['Config']['User'],scope_name(),anchor=True)
    need(info['Path']=='python' and info['Args']==['-I','-S','-B','-c',anchor_program()]
         and not info['Mounts'],'anchor command')
    need(info['Id']==cid and info['Image']==image and info['State']['Running'] is True
         and info['RestartCount']==0 and info['HostConfig']['CgroupParent']==docker_parent()
         and pid>1 and (path/'cgroup.procs').read_text().split()==[str(pid)]
         and (path/'cgroup.threads').read_text().split()==[str(pid)],'anchor identity')
    need(not any(v for events in parent_counts(path).values() for v in events.values()),'anchor pressure')
    with live(pid) as proc:
        membership=(proc/'cgroup').read_text().strip()
        need(membership=='0::/'+scope_name()+'/'+cid,'anchor membership')
        result=dict(id=cid,pid=pid,group=status(path),started=info['State']['StartedAt'],
                    membership=membership,birth=relation(proc)[1])
        if _cold_observers.get() is not None:
            result['command']=[info['Path'],*info['Args']]
        return result

from receipt_diagnostics import cumulative

def close_scope(path,parent,counts,anchor=None,image=None):
    need(status(path)==[parent,None],'post-removal identity')
    if anchor:
        need(anchor_state(anchor,image)==json.loads((out/'anchor').read_bytes()),'anchor drift')
        need([p.name for p in path.parent.iterdir() if p.is_dir()]==[layout.target(base,anchor).name],'residual leaf')
    expected=str(int(bool(anchor)))
    need(not (path.parent/'cgroup.procs').read_text().strip() and
         (path.parent/'pids.current').read_text().strip()==expected and
         parse('cgroup.events',(path.parent/'cgroup.events').read_text())['populated']==int(expected),
         'scope occupied')
    observed=parent_counts(path.parent)
    need(status(path)==[parent,None] and observed==counts,'post-removal event')
    return dict(parent=parent,counts=observed,at=time.monotonic_ns())

def cold_inputs(mode,upstream,blobs):
    # No default Docker endpoint and no archive-selected commands.
    if mode!='--cold-nine':
        need(upstream is None and blobs is None,'unexpected cold inputs')
        return None
    import cold_source
    from ancestry import expected_cases
    from cold_schedule import ORDER
    need(callable(upstream) and upstream is not cmd and callable(getattr(upstream,'resolve_public',None))
         and callable(getattr(upstream,'read_policy',None))
         and type(blobs) is dict
         and all(type(v) is bytes for v in blobs.values()),'missing isolated upstream')
    need(cold_source.digest(cold_source.canonical(cold_source.manifest(blobs)))==cold_source.PIN,
         'cold source drift')
    cases=expected_cases(mode)
    need(tuple(ORDER)==cases,'cold supervisor order')
    return cases


def supervise_cold(upstream,blobs):
    """Synthetic host adapter only. Caller must independently constrain the upstream daemon."""
    from functools import partial
    from closed import boundary
    need(sys.argv[3:]==['--cold-nine'] and __name__=='trial','cold supervisor entry')
    blobs=dict(blobs)
    cold_inputs(sys.argv[3],upstream,blobs)
    def stop(*_):raise TimeoutError('bounded cold trial')
    previous=signal.signal(signal.SIGTERM,stop)
    try:
        save('initial-network',boundary(os.getpid()))
        sp.run(['ip','link','set','lo','up'],check=True,timeout=5)
        if os.environ.get('S2_COLD_LATE')=='1':
            need(not os.environ.get('S2_LATE') and not os.environ.get('S2_DELAY_UNMOUNT'),'mixed fixture')
            observed_cell(Path(sys.argv[2]),sys.argv[3],upstream,blobs)
        else:
            supervise(base,Path(sys.argv[2]),partial(exercise,upstream=upstream,blobs=blobs),sys.argv[3])
    finally:
        signal.signal(signal.SIGTERM,previous)


def exercise(backend_args,child,expected,barrier,*,upstream=None,blobs=None):
    from contextlib import ExitStack
    with ExitStack() as pending:
        readers=pending if os.environ.get('S2_LATE')=='1' else None
        need(readers is None or sys.argv[3:] in (['--closed-nine'],['--closed-deadline'],['--closed-pressure']),'late mode')
        return exercise_scoped(backend_args,child,expected,barrier,upstream=upstream,blobs=blobs,readers=readers)


def exercise_scoped(backend_args,child,expected,barrier,*,upstream,blobs,readers):
    image=sys.argv[1]
    need(sys.argv[3:] in (['--anchored-disk'],['--offline-seven'],['--closed-pair'],['--closed-nine'],['--closed-deadline'],['--closed-pressure'],['--cold-nine']),'fixture mode')
    cold=cold_inputs(sys.argv[3],upstream,blobs)
    layout.select(base,driver)
    disk=Path(sys.argv[2])
    version=os.environ.get('FIXTURE_PYTHON','3.11')
    plan=None
    if cold:
        cases=cold
    else:
        programs=next(ast.literal_eval(n.value) for n in ast.parse((base/'admission_probe.py').read_text()).body
                      if isinstance(n,ast.Assign) and n.targets[0].id=='programs')
        programs['forced_stop']='import time; time.sleep(10)'
        cases=['short','exit137','pids','oom','forced_stop']
    if sys.argv[3] in ('--offline-seven','--closed-pair','--closed-nine','--closed-deadline','--closed-pressure'):
        from offline_plan import load,STAGES
        plan=load((base/'plan.json').read_bytes(),version)
        programs=plan['commands']
        cases=STAGES
        save('plan',plan)
    paired=sys.argv[3] in ('--closed-pair','--closed-nine','--closed-deadline','--closed-pressure')
    if paired:
        import closed
        plan=closed.load((base/'closed.json').read_bytes(),plan['image'])|{'files':plan['files']}
        save('online-commands',plan['commands'])
        if sys.argv[3] in ('--closed-nine','--closed-deadline','--closed-pressure'):
            cases=cases[:4]+list(closed.ONLINE)+cases[4:]
            programs=programs|plan['commands']
            if sys.argv[3]=='--closed-pressure':
                import pressure
                need(readers is not None and 'S2_DELAY_UNMOUNT' not in os.environ,'pressure mode')
                cases.extend(pressure.NAMES)
                programs.update(pressure.programs())
            if sys.argv[3]=='--closed-deadline':
                from deadline import NAME,CONTROL
                need(readers is not None and 'S2_DELAY_UNMOUNT' not in os.environ,'control mode')
                cases.append(NAME)
                programs[NAME]=CONTROL
        else:
            cases=closed.ONLINE
            programs=plan['commands']
    if 'S2_ABORT_EXIT' in os.environ:
        need(os.environ['S2_ABORT_EXIT']=='137' and sys.argv[3:]==['--closed-nine']
             and readers is not None and not cold and 'S2_DELAY_UNMOUNT' not in os.environ,
             'abort control scope')
        from abort_check import STAGE,SCRIPT
        programs[STAGE]=SCRIPT
    (base/'runtime').mkdir(mode=0o700)
    (base/'empty.json').write_text('{}')
    shim=Path('/usr/bin/containerd-shim-runc-v2').resolve(strict=True)
    save('host-pins',dict(exe=str(shim),sha=digest(shim),runtime=digest('/usr/bin/runc')))
    mounts=[line for line in Path('/proc/self/mountinfo').read_text().splitlines()
            if line.split()[4]=='/sys/fs/cgroup']
    need(len(mounts)==1,'ambiguous hierarchy')
    front,back=mounts[0].split(' - ')
    need(front.split()[3]=='/' and back.split()[0]=='cgroup2' and
         not {'memory_localevents','pids_localevents'} & set(back.split()[2].split(',')),'event propagation')
    save('hierarchy',mounts)
    need(not (Path('/sys/fs/cgroup')/scope_name()).exists(),'scope collision')
    retained={}
    anchor=None
    daemon=sp.Popen(['/usr/bin/dockerd','--group=root',*backend_args,'--config-file='+str(base/'empty.json'),'--host='+sock,
        '--data-root='+str(disk/'data'),'--exec-root='+str(base/'runtime/exec'),'--pidfile='+str(base/'runtime/daemon.pid'),
        '--bridge=none','--iptables=false','--ip6tables=false','--ip-forward=false','--ip-masq=false',
        '--exec-opt=native.cgroupdriver='+driver,'--add-runtime=evidence='+str(base/'observe')],
        stdout=(out/'daemon.log').open('xb'),stderr=sp.STDOUT)
    try:
        for i in range(80):
            need(daemon.poll() is None,'private daemon exited')
            if (base/'runtime/d.sock').exists():
                try:
                    info=cmd('info','--format','{{.CgroupDriver}} {{.CgroupVersion}}')
                    break
                except sp.CalledProcessError:pass
            time.sleep(.1)
        else:raise TimeoutError('private daemon')
        need(info==driver+' 2','driver')
        from backend import verify_log
        verify_log((out/'daemon.log').read_text(),base/'containerd.sock')
        barrier('load')
        cmd('load','-i',str(disk/'image.tar'),timeout=25)
        need(cmd('image','inspect',image,'--format','{{.Id}}')==image,'image')
        ref=json.loads(cmd('image','inspect',image))[0]
        env=ref['Config']['Env']
        keys=[v.split('=',1)[0] for v in env]
        need(len(set(keys))==len(keys) and 'PATH' in keys and set(keys)<=
             {'PATH','LANG','GPG_KEY','PYTHON_VERSION','PYTHON_SHA256','PYTHON_PIP_VERSION',
              'PYTHON_GET_PIP_URL','PYTHON_GET_PIP_SHA256','PYTHON_SETUPTOOLS_VERSION'} and
             any(v.startswith('PYTHON_VERSION='+version+'.') for v in env),'fixture image environment')
        anchor=cmd('create','--runtime=runc','--cgroup-parent='+docker_parent(),'--network=none','--read-only',
                   '--ipc=none','--cap-drop=ALL','--security-opt=no-new-privileges','--user=65534:65534',
                   '--memory=64m','--memory-swap=64m','--pids-limit=8','--cpus=0.1',image,
                   'python','-I','-S','-B','-c',anchor_program())
        created=json.loads(cmd('inspect',anchor))[0]
        save('anchor-created',inspect_fixture(created,anchor,image,env,False,anchor=True))
        cmd('start',anchor)
        for _ in range(30):
            if cmd('logs',anchor)=='anchor-ready-v1':break
            time.sleep(.05)
        else:raise TimeoutError('anchor ready')
        save('anchor',anchor_state(anchor,image))
        from diskprobe import allocate
        with allocate(out,disk,image,save,plan) as (root,volume):
            if cold:
                import cold_launch
                cold_launch.exercise(root,volume,image,child,expected,barrier,env,anchor,retained,
                                     daemon.pid,upstream,blobs)
                need(tuple(retained)==cases and volume.get('network_review')==dict(
                    network_id=volume['private_network']['id'],cell=volume['execution_id'],
                    scope='synthetic',production_eligible=False),'incomplete cold review')
            else:
                from contextlib import ExitStack
                with ExitStack() as proxy:
                    if paired:
                        proxy.enter_context(closed.bridge(cmd,base,root,image,daemon,volume,plan,plan))
                    previous=None
                    for case in cases:
                        if case=='build_and_installation' and paired:
                            closed.promote(root,volume)
                        barrier(case+':create')
                        retained[case]=trial(case,programs[case],image,child,expected,barrier,env,previous,anchor,root,volume,plan,readers=readers)
                        if isinstance(programs[case],list):
                            from receipt_diagnostics import before_next
                            identity=dict(image=image,python_version=version,commit=os.environ['GITHUB_SHA'],
                                          run_id=os.environ['GITHUB_RUN_ID'],attempt=os.environ['GITHUB_RUN_ATTEMPT'])
                            previous=before_next(retained[case],case,programs[case],volume['records'][-1],
                                                 identity,volume['execution_id'],previous,lambda key:(out/key).read_bytes())
                        else:
                            observed=json.loads(retained[case])
                            if sys.argv[3]=='--closed-pressure':
                                pressure.verify(observed)
                            previous=observed['closed']
                        barrier(case+':removed')
                        if paired and case==closed.ONLINE[-1]:
                            proxy.close()
                            closed.confirm_shutdown(root,volume,retained)
            if readers is not None:save('before-unmount',time.monotonic_ns())
        if readers is not None:save('after-unmount',time.monotonic_ns())
    finally:
        try:
            if anchor:
                cmd('rm','-f',anchor)
                need(not cmd('ps','-aq','--filter','id='+anchor),'anchor residual')
                save('anchor-removed',anchor)
        finally:
            daemon.terminate()
            status=daemon.wait(timeout=12)
        scope=Path('/sys/fs/cgroup')/scope_name()
        if driver=='systemd':
            for _ in range(50):
                if not scope.exists():break
                time.sleep(.05)
            need(not scope.exists(),'systemd scope residual')
        elif scope.exists():
            try:
                if len(retained)==len(cases):
                    rows=[json.loads(retained[k]) for k in cases]
                    last=rows[-1]
                    save('scope-close',close_scope(scope/last['id'],last['closed']['parent'],cumulative(rows)))
            finally:
                scope.rmdir()  # Only the empty private parent can be removed.
        elif len(retained)==len(cases):raise ValueError('missing final scope')
        if readers is not None:save('after-daemon',time.monotonic_ns())
        save('shutdown.json',dict(status=status,scope_exists=scope.exists()))
        need(status==0,'daemon cleanup')
        losses=[p.name for p in base.glob('lost-*')]
        save('losses',losses)
        need(not losses,'journal loss')
        expected_ids={json.loads(data)['id'] for data in retained.values()}
        if (out/'stage2-volumes').is_dir():expected_ids.add('stage2-volumes')
        if len(retained)==len(cases):
            from diskprobe import journal
            journal(out,volume)
        actual_ids={f.name for f in out.iterdir() if f.is_dir()}
        if actual_ids!=expected_ids:
            save('callback-mismatch',dict(expected=sorted(expected_ids),observed=sorted(actual_ids)))
            if sys.exc_info()[0] is None:raise ValueError('unbound callbacks')
        for case,expected_row in retained.items():
            need((out/(case+'.json')).read_bytes()==expected_row,'late case change')
            r=json.loads(expected_row)
            need(digest(out/(r['id']+'.start'))==r['start_sha'],'late start change')
            _,audit=replay(out,r['id'],r['start']['group'],r['released'],r['checked'],
                           dict(host_pins(r['id']),parent=r['parent'],peer=r['peer']))
            need(audit==r['journal'],'late callback')
    from receipt_diagnostics import export
    identity=dict(image=image,python_version=os.environ['FIXTURE_PYTHON'],
                  commit=os.environ['GITHUB_SHA'],run_id=os.environ['GITHUB_RUN_ID'],
                  attempt=os.environ['GITHUB_RUN_ATTEMPT'])
    save('measurement.json',export(retained,cases,volume,identity,lambda name:(out/name).read_bytes(),
         [str(p.relative_to(out)) for p in out.rglob('*') if p.is_file()],driver))
    return retained

def release_layers(disk,image):
    # Only for the closed fixture, after private.supervise verified manager exit.
    from cleanup_gate import check
    identity={k:os.environ['GITHUB_'+v] for k,v in
              [('run','RUN_ID'),('attempt','RUN_ATTEMPT'),('commit','SHA'),('job','JOB')]}
    check(out,identity,image,str(base),str(disk),Path('/proc/self/mountinfo').read_bytes())
    data=disk/'data'
    need(shutil.rmtree.avoids_symlink_attacks and disk.resolve()==disk and
         disk.lstat().st_uid==0 and disk.lstat().st_mode==0o40700 and
         data.resolve()==data and data.is_dir() and data.lstat().st_uid==0,'layer scope')
    save('before-layer-release',time.monotonic_ns())
    shutil.rmtree(data)
    need(not os.path.lexists(data),'layer cleanup')
    save('after-layer-release',time.monotonic_ns())

def dispatch(disk,mode):
    if os.environ.get('S2_LATE')!='1':
        return supervise(base,disk,exercise,mode)
    need(sys.argv[3:]==[mode] and mode in ('--closed-nine','--closed-deadline','--closed-pressure'),'late mode')
    return observed_cell(disk,mode,None,None)

def observed_cell(disk,mode,upstream,blobs):
    from contextlib import ExitStack
    from functools import partial
    need(sys.argv[3:]==[mode] and mode in ('--closed-nine','--closed-deadline','--closed-pressure','--cold-nine') and
         _cold_observers.get() is None,'observer mode')
    cold=cold_inputs(mode,upstream,blobs)
    with ExitStack() as pending:
        from layer_trial import run_layers
        if cold:
            from cell_window import plan
            pending.cold_start_ns=time.monotonic_ns()
            timing=plan(pending.cold_start_ns)
            save('cold-timing',timing)
            token=_cold_observers.set(pending)
            pending.callback(_cold_observers.reset,token)
        run=partial(run_layers,save=save,exercise_scoped=exercise_scoped,upstream=upstream,blobs=blobs,readers=pending)
        supervise(base,disk,run,mode)
        release_layers(disk,sys.argv[1])
        released=time.monotonic_ns()
        if cold:need(released<=timing['deadline_ns'],'cold cell deadline')
        pending.cell_released_ns=released
        save('cell-released',pending.cell_released_ns)

if __name__=='__main__':
    need('--cold-nine' not in sys.argv,'cold host adapter required')
    def stop(*_): raise TimeoutError('bounded trial')
    signal.signal(signal.SIGTERM,stop)
    if sys.argv[3] in ('--closed-pair','--closed-nine','--closed-deadline','--closed-pressure'):
        from closed import boundary
        save('initial-network',boundary(os.getpid()))
        sp.run(['ip','link','set','lo','up'],check=True,timeout=5)
    dispatch(Path(sys.argv[2]),sys.argv[3])
