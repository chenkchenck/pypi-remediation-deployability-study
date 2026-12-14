"""Synthetic only. Observe a fresh cgroup v2 parent before and after target lifetime."""
import subprocess,json,os,uuid,time
from pathlib import Path
from runtime26 import cmd,base
loads={'short':'pass','exit137':'raise SystemExit(137)','oom':'x=bytearray(256*1024**2)',
       'pids':"""import os,time
try:
 for _ in range(40):
    if not os.fork():time.sleep(.25);os._exit(0)
except BlockingIOError:pass
else:raise RuntimeError('no limit')
while True:
 try:os.wait()
 except ChildProcessError:break
"""}
def snap(p):
    keys=['memory.events','pids.events','cpu.stat','memory.peak','pids.current']
    return dict(inode=p.stat().st_ino,t=time.monotonic(),children=sorted(x.name for x in p.iterdir() if x.is_dir()),
        counters={k:(p/k).read_text().strip() for k in keys})
def counter(s,k,e):return int(dict(x.split() for x in s['counters'][k].splitlines())[e])
def run(v,image,mode,out):
    uid=uuid.uuid4().hex
    parent='study'+uid+'.slice'
    root=Path('/sys/fs/cgroup')/parent
    args=['--cgroup-parent='+parent,'--read-only','--ipc=none','--network=none','--user=65534:65534',
          '--security-opt=no-new-privileges','--cap-drop=ALL','--memory=128m','--memory-swap=128m','--pids-limit=16','--cpus=1',image,'python','-B','-c']
    record=dict(synthetic=True,version=v,mode=mode,image=image,parent=parent,commit=os.environ['GITHUB_SHA'],run=os.environ['GITHUB_RUN_ID'],attempt=os.environ['GITHUB_RUN_ATTEMPT'])
    assert not root.exists()
    ids=[]
    try:
        anchor=cmd('docker','run','-d',*args,'import time;time.sleep(80)')
        ids.append(anchor)
        before=record['before']=snap(root)
        assert before['children']==['docker-'+anchor+'.scope']
        child=cmd('docker','create',*args,loads[mode])
        ids.append(child)
        record.update(anchor=anchor,child=child)
        cmd('docker','start',child)
        cmd('docker','wait',child)
        info=json.loads(cmd('docker','inspect',child))[0]
        assert info['Id']==child and info['HostConfig']['CgroupParent']==parent
        state=record['state']=info['State']
        assert not state['Running'] and state['Pid']==0 and not state['Error']
        for i in range(30):
            after=record['after']=snap(root)
            if after['children']==before['children']:break
            time.sleep(.1)
        assert after['children']==before['children'] and after['inode']==before['inode']
        assert cmd('docker','inspect','-f','{{.State.Running}}',anchor)=='true'
        for k,e in [('memory.events','oom_kill'),('pids.events','max')]:
            record[e]=counter(after,k,e)-counter(before,k,e)
        assert state['ExitCode']==(137 if mode in ('oom','exit137') else 0)
        assert state['OOMKilled']==(mode=='oom')
        record['consistent']=((record['oom_kill']>0)==(mode=='oom') and (record['max']>0)==(mode=='pids'))
        print(v,mode,record['oom_kill'],record['max'],flush=True)
    finally:
        try:
            if ids:cmd('docker','rm','-f',*reversed(ids))
            record['removed']=all(not cmd('docker','ps','-aq','--filter','id='+cid) for cid in ids)
        finally:
            with (out/(v+'-'+mode+'.json')).open('x') as f:json.dump(record,f)
    return record['consistent'] and record['removed']
if __name__=='__main__':
    out=Path(os.environ['RUNNER_TEMP'])/'terminal'
    out.mkdir()
    assert cmd('docker','info','-f','{{.CgroupDriver}}')=='systemd'
    results=[]
    for v,image in json.loads((base.parent/'audit25/images.json').read_bytes()).items():
        cmd('docker','pull','--platform','linux/amd64',image)
        for mode in loads:results.append(run(v,image,mode,out))
    assert len(results)==12 and all(results)
