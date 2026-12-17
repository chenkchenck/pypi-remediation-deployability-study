"""Host observations. No target-provided counters are used for admission."""
import errno,hashlib,json,os,subprocess as sp,time
from pathlib import Path
from resource_contract import ScratchEvidence,admit
base=Path(__file__).resolve().parent
raw=(base/'resources.json').read_bytes()
policy=json.loads(raw)
fingerprint=hashlib.sha256(raw).hexdigest()

def cmd(*args):
    return sp.check_output(args,text=True,timeout=100).strip()

def space(p):
    s=os.statvfs(p)
    return [s.f_bavail*s.f_frsize,s.f_favail]

def admission(root,disk):
    s=os.statvfs(root)
    fs=cmd('findmnt','-n','-M',root,'-o','FSTYPE,OPTIONS')
    kind,opts=fs.split()
    opts=set(opts.split(','))
    cap=s.f_blocks*s.f_frsize
    host=space(disk.parent)
    if (kind!='ext4' or 'noexec' in opts or not {'nosuid','nodev','rw'}<=opts or
        disk.stat().st_size!=policy['nominal_bytes'] or cap>policy['nominal_bytes'] or
        s.f_files!=policy['nominal_inodes'] or host[0]<policy['host_reserve']):
        raise ValueError('volume contract')
    admit(ScratchEvidence(cap,s.f_files,*space(root),True,True,True),
          policy['min_free_bytes'],policy['min_free_inodes'])
    return dict(filesystem_capacity=cap,inodes=s.f_files,available=space(root),
                host=host,mount=str(root),filesystem=fs,config=policy)

def observe(cid,root,record,limit):
    record['terminal_events']='INCONCLUSIVE'
    start=time.monotonic()
    pid=int(cmd('docker','inspect','-f','{{.State.Pid}}',cid))
    if pid<=0:raise RuntimeError('monitor missed process')
    rel=Path(f'/proc/{pid}/cgroup').read_text().strip().split('0::')[-1]
    if cid not in rel:raise RuntimeError('cgroup binding')
    cg=Path('/sys/fs/cgroup')/rel.lstrip('/')
    record['cgroup']=rel
    rows=record['samples']=[]
    waiter=sp.Popen(['docker','wait',cid],stdout=sp.DEVNULL)
    try:
        while waiter.poll() is None:
            elapsed=time.monotonic()-start
            if elapsed>=limit:
                record['timeout']=True
                cmd('docker','kill',cid)
                break
            try:
                data={k:(cg/k).read_text().strip() for k in
                  'memory.max memory.peak memory.current memory.events cpu.max cpu.stat pids.max pids.current pids.events'.split()}
            except OSError as exc:
                record['read_errno']=exc.errno
                record['monitor_status']='failed'
                if exc.errno not in (errno.ENODEV,errno.ENOENT,errno.ESRCH):raise
                info=json.loads(cmd('docker','inspect',cid))[0]
                state=info['State']
                record['state_at_loss']=state
                if info['Id']!=cid or state['Status']!='exited' or state['Running'] or state['Pid']!=0 or state['Error']:
                    raise RuntimeError('monitor loss without confirmed exit') from exc
                if waiter.wait(timeout=3)!=0:raise RuntimeError('wait failed')
                record['monitor_status']='exit_observed_missing_terminal'
                break
            rows.append(dict(t=elapsed,space=space(root),host=space(root.parent),metrics=data))
            time.sleep(.1)
        if waiter.wait(timeout=10):raise RuntimeError('wait failed')
    finally:
        if waiter.poll() is None:
            waiter.kill()
            waiter.wait()
        record['elapsed']=time.monotonic()-start
        if rows:
            record['observed_delta']=deltas(rows)
            record['last_sample_age']=record['elapsed']-rows[-1]['t']
    if not rows:
        record['monitor_status']='failed'
        raise RuntimeError('no host samples')
    record.setdefault('monitor_status','sampled_missing_terminal')

def remove(cid,record):
    cmd('docker','rm','-f',cid)
    if cmd('docker','ps','-aq','--no-trunc','--filter','id='+cid):
        raise RuntimeError('residual container')
    if 'cgroup' in record:
        cg=Path('/sys/fs/cgroup')/record['cgroup'].lstrip('/')
        if cg.exists() and (cg/'cgroup.procs').read_text().strip():
            raise RuntimeError('residual processes')
    record['removed']=True

def deltas(rows):
    def counters(x):
        return {k+'.'+f:int(n) for k in ('memory.events','pids.events')
                for f,n in (line.split() for line in x['metrics'][k].splitlines())}
    initial=last=counters(rows[0])
    if not {'memory.events.oom_kill','memory.events.oom','pids.events.max'}<=initial.keys():
        raise ValueError('missing kernel events')
    for row in rows[1:]:
        now=counters(row)
        if now.keys()!=last.keys() or any(now[k]<last[k] for k in last):
            raise ValueError('counter discontinuity')
        last=now
    return {k:last[k]-initial[k] for k in last}

METRICS='memory.max memory.peak memory.current memory.events cpu.max cpu.stat pids.max pids.current pids.events'.split()

def launch_observed(cid,parent,root,r,limit):
    """Watch the exact Docker systemd scope before start. No payload handshake."""
    import re
    if not re.fullmatch(r'[0-9a-f]{64}',cid) or not re.fullmatch(r'study[0-9a-f]{32}\.slice',parent):
        raise ValueError('scope identity')
    cg=Path('/sys/fs/cgroup')/parent/('docker-'+cid+'.scope')
    if cg.exists():raise RuntimeError('preexisting leaf')
    r.update(cgroup='/'+parent+'/'+cg.name,samples=[],terminal_events='INCONCLUSIVE',monitor_status='failed')
    from docker_exit import match,verified
    def inspect_scope():
        info,=json.loads(cmd('docker','inspect',cid))
        if (info['Id']!=cid or info['Config']['Image']!=r['image']
                or info['HostConfig']['CgroupParent']!=parent):
            raise RuntimeError('scope binding')
        return info
    enforced = False
    start=r['monitor_started_at']=time.monotonic()
    with sp.Popen(['docker','start',cid],stdout=sp.DEVNULL) as launch:
        waiter=None
        try:
            while True:
                elapsed=time.monotonic()-start
                if launch.poll() is not None and waiter is None:
                    if launch.returncode:raise RuntimeError('docker start')
                    waiter=sp.Popen(['docker','wait',cid],stdout=sp.DEVNULL)
                if waiter and waiter.poll() is not None:break
                if elapsed>=limit:
                    r['timeout']=True
                    cmd('docker','kill',cid)
                    break
                try:
                    inode=cg.stat().st_ino
                    if r.setdefault('leaf_inode',inode)!=inode:raise RuntimeError('scope replaced')
                    metrics={k:(cg/k).read_text().strip() for k in METRICS}
                    if cg.stat().st_ino!=inode:raise RuntimeError('scope replaced')
                except OSError as e:
                    if e.errno not in (errno.ENODEV,errno.ENOENT,errno.ESRCH):raise
                    if 'leaf_inode' not in r:
                        time.sleep(.002)
                        continue
                    # A later successful docker wait cannot establish that the
                    # container was already stopped when the sample failed.
                    r.update(read_errno=e.errno,read_failed_at=time.monotonic())
                    prior=r['state_at_read_loss']=inspect_scope()['State']
                    r['state_observed_at']=time.monotonic()
                    if not verified(prior):
                        raise RuntimeError('live or ambiguous monitor loss')
                    if launch.wait(timeout=3):raise RuntimeError('start failed')
                    if not waiter:waiter=sp.Popen(['docker','wait',cid],stdout=sp.DEVNULL)
                    if waiter.wait(timeout=3):raise RuntimeError('wait failed')
                    break
                # A scope may exist before runc installs the limits. Preserve these rows.
                live=bool(int(metrics['pids.current']))
                r['samples'].append(dict(t=elapsed,metrics=metrics,live=live,space=space(root),host=space(root.parent)))
                if live:
                    effective = (metrics['memory.max'] == str(policy['memory'])
                                 and metrics['pids.max'] == str(policy['pids'])
                                 and metrics['cpu.max'] == '200000 100000')
                    if enforced and not effective:
                        raise RuntimeError('limits changed after admission')
                    if effective and not enforced:
                        r['first_limited_sample'] = elapsed
                        enforced = True
                time.sleep(.05 if enforced else .001)
            if waiter is None or waiter.wait(timeout=10):raise RuntimeError('wait missing')
            info=inspect_scope()
            r['exit_observed_at']=time.monotonic()
            r['waited_exit']=match(info,cid,r)
            rows=r['samples']
            if not enforced:
                raise RuntimeError('no effective limit sample')
            r.update(observed_delta=deltas(rows),monitor_status='sampled_missing_terminal')
        finally:
            r['elapsed']=time.monotonic()-start
            for proc in (launch,waiter):
                if proc and proc.poll() is None:
                    proc.kill()
                    proc.wait()
