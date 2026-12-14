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
