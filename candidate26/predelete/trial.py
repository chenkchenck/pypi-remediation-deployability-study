"""One synthetic mechanism trial, private daemon only. No production API."""
import os,sys,time,subprocess as sp,json,signal,ast,shutil,tempfile
from pathlib import Path
base=Path(__file__).resolve().parent
sys.path.insert(0,str(base))
from snapshot import sample,validate,need,parse
out=base/'out'
sock='unix://'+str(base/'d.sock')
docker=['/usr/bin/docker','--host',sock]
def cmd(*args,timeout=8):
    return sp.check_output([*docker,*args],timeout=timeout,text=True).strip()
def save(file,obj):
    with (out/file).open('x') as f:json.dump(obj,f)
def parent_counts(root):
    return {k:parse(k,(root/k).read_text().strip()) for k in ('memory.events','pids.events')}
def trial(name,script,image):
    if name=='oom':
        free=int(next(x for x in Path('/proc/meminfo').read_text().splitlines() if x.startswith('MemAvailable:')).split()[1])
        need(free>=7*1024**2,'host reserve')
    row=dict(stage=name,synthetic=True,production=False,image=image)
    cid=cmd('create','--runtime=evidence','--cgroup-parent=/'+base.name,'--platform=linux/amd64',
        '--network=none','--read-only','--ipc=none','--user=65534:65534','--cap-drop=ALL',
        '--security-opt=no-new-privileges','--memory=4g','--memory-swap=4g','--pids-limit=128','--cpus=2',
        '-i',image,'python','-I','-B','-S','-c',"import os; assert os.read(0,1)==b'G';"+'exec('+repr(script)+')')
    row['id']=cid
    attach=None
    try:
        (base/'expected').write_text(cid)
        attach=sp.Popen([*docker,'start','-ai',cid],stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE)
        for i in range(80):
            info=json.loads(cmd('inspect',cid))[0]
            if info['State']['Running']:break
            need(attach.poll() is None,'attach failure')
            time.sleep(.03)
        pid=info['State']['Pid']
        need(pid>1 and info['Id']==cid and info['Image']==image,'identity')
        row.update(pid=pid,host=info['HostConfig'],user=info['Config']['User'])
        path=Path('/sys/fs/cgroup')/base.name/cid
        row['membership']=Path('/proc',str(pid),'cgroup').read_text().strip()
        need(row['membership']=='0::/'+base.name+'/'+cid,'membership')
        row['limits']={k:(path/k).read_text().strip() for k in ['cpu.max','pids.max','memory.max','memory.swap.max']}
        need(list(row['limits'].values())==['200000 100000','128','4294967296','0'],'limits')
        row['baseline']=parent_counts(path.parent)
        sample(path,row.setdefault('start',{}))
        row['released']=time.monotonic_ns()
        attach.stdin.write(b'G');attach.stdin.flush()
        if name=='forced_stop':
            time.sleep(.2)
            cmd('kill',cid)
        stdout,stderr=attach.communicate(timeout=14)
        row.update(stdout=stdout.decode(),stderr=stderr.decode(),attached=attach.returncode)
        state=row['state']=json.loads(cmd('inspect',cid))[0]['State']
        row['checked']=time.monotonic_ns()
        row['end']=parent_counts(path.parent)
        paths=list(out.glob(cid+'-*.json'))
        need(len(paths)==1,'delete observer count '+str(len(paths)))
        event=json.loads(paths[0].read_bytes())
        need(event['id']==cid and 'error' not in event,'snapshot lost')
        final=event['snapshot']
        need(row['released']<event['entered']<=final['begin']<final['end']<=event['delegate_at']<row['checked'],'order')
        need(state['Status']=='exited' and state['Pid']==0 and not state['Error'] and
             state['ExitCode']==attach.returncode==(137 if name in ('oom','exit137','forced_stop') else 0)
             and state['OOMKilled'] is (name=='oom'),'runtime')
        if name=='short':need(stdout.strip()==b'started','payload')
        if name=='pids':need(stdout.strip()==b'limit 127','pid payload')
        delta={k:row['end'][f][k]-row['baseline'][f][k] for f,k in
               [('memory.events','oom'),('memory.events','oom_kill'),('pids.events','max')]}
        need((delta['max']>0)==(name=='pids'),'PID control')
        initial=row['start']['entries']
        row['verdict']=validate(row['start'],final,last_peak=int(initial[4][2]),
            last_cpu=parse('cpu.stat',initial[5][2])['usage_usec'],parent_delta=delta,docker_oom=state['OOMKilled'])
        print(name,'readback consistent',flush=True)
    finally:
        try:
            cmd('rm','-f',cid)
            if attach and attach.poll() is None:attach.wait(timeout=3)
            row['removed']=not cmd('ps','-aq','--filter','id='+cid)
            need(row['removed'],'residual')
        finally:save(name+'.json',row)

def main():
    image=sys.argv[1]
    disk=Path(sys.argv[2])
    programs=next(ast.literal_eval(n.value) for n in ast.parse((base/'admission_probe.py').read_text()).body
                  if isinstance(n,ast.Assign) and n.targets[0].id=='programs')
    programs['forced_stop']='import time; time.sleep(10)'
    (base/'empty.json').write_text('{}')
    daemon=sp.Popen(['dockerd','--config-file='+str(base/'empty.json'),'--host='+sock,
        '--data-root='+str(disk/'data'),'--exec-root='+str(base/'exec'),'--pidfile='+str(base/'daemon.pid'),
        '--bridge=none','--iptables=false','--ip6tables=false','--ip-forward=false','--ip-masq=false',
        '--exec-opt=native.cgroupdriver=cgroupfs','--add-runtime=evidence='+str(base/'observe')],
        stdout=(out/'daemon.log').open('xb'),stderr=sp.STDOUT)
    try:
        for i in range(80):
            need(daemon.poll() is None,'private daemon exited')
            if (base/'d.sock').exists():
                try:
                    info=cmd('info','--format','{{.CgroupDriver}} {{.CgroupVersion}}')
                    break
                except sp.CalledProcessError:pass
            time.sleep(.1)
        else:raise TimeoutError('private daemon')
        need(info=='cgroupfs 2','driver')
        cmd('load','-i',str(disk/'image.tar'),timeout=25)
        need(cmd('image','inspect',image,'--format','{{.Id}}')==image,'image')
        for case in ('short','exit137','pids','oom','forced_stop'):
            trial(case,programs[case],image)
    finally:
        daemon.terminate()
        status=daemon.wait(timeout=12)
        scope=Path('/sys/fs/cgroup')/base.name
        if scope.exists():
            scope.rmdir()  # Only the empty private parent can be removed.
        save('shutdown.json',dict(status=status,scope_exists=scope.exists()))
        need(status==0,'daemon cleanup')
if __name__=='__main__':
    def stop(*_): raise TimeoutError('bounded trial')
    signal.signal(signal.SIGTERM,stop)
    main()
