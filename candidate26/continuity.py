"""Bounded synthetic soak on a disposable runner. No package inputs."""
import json,os,time,sys
from pathlib import Path
from runtime26 import cmd,observe,remove,space,base
from stress import volume
out=Path(os.environ['RUNNER_TEMP'])/'continuity'
out.mkdir()
script="""import os,sys,subprocess,time,pathlib,errno
time.sleep(.7)
mode=sys.argv[1]
p=pathlib.Path('/scratch/data')
assert not p.exists()
if mode=='oom':
    child=subprocess.run([sys.executable,'-c','b=bytearray(256*1024*1024)'])
    assert child.returncode==-9
    time.sleep(1)
elif mode=='soak':
    for i in range(60):
        p.write_bytes(b'a'*1048576)
        p.unlink()
        time.sleep(1)
elif mode=='cancel':time.sleep(20)
elif mode=='compound':
    try:
        with p.open('wb',buffering=0) as f:
            for i in range(40):f.write(b'x'*1048576)
    except OSError as e:assert e.errno==errno.ENOSPC
    else:raise ValueError('quota')
    print('ENOSPC',flush=True)
    time.sleep(20)
"""
def one(v,image,mode,cell):
    uid=mode+'-'+v
    r=dict(execution_id=uid,synthetic=True,python_version=v,image=image,stage=mode,
        run_id=os.environ['GITHUB_RUN_ID'],attempt=os.environ['GITHUB_RUN_ATTEMPT'],commit=os.environ['GITHUB_SHA'],
        before=space(cell.parent))
    cid=cmd('docker','create','--user=65534:65534','--cap-drop=ALL','--security-opt=no-new-privileges',
        '--memory=128m','--memory-swap=128m','--network=none','--ipc=none','--pids-limit=32','--cpus=1',
        '--read-only','-v',str(cell)+':/scratch:rw',image,'python','-B','-c',script,mode)
    r['container']=cid
    try:
        cmd('docker','start',cid)
        observe(cid,cell.parent,r,3 if mode in ('compound','cancel') else 90)
        r['state']=json.loads(cmd('docker','inspect',cid))[0]['State']
        r['logs']=cmd('docker','logs',cid)
        assert r['state']['Pid']==0 and not r['state']['Running']
        if mode=='oom':
            assert r['observed_delta']['memory.events.oom_kill']>=1
        elif mode=='soak':
            assert r['elapsed']>=60 and r['state']['ExitCode']==0
        else:
            assert r['timeout'] and r['state']['ExitCode']==137
            if mode=='compound':assert 'ENOSPC' in r['logs']
    finally:
        try:
            remove(cid,r)
            cmd('sudo','find',cell,'-mindepth','1','-delete')
            cmd('sync','-f',cell.parent)
            r['after']=space(cell.parent)
            assert r['after']==r['before']
        finally:
            with (out/(uid+'.json')).open('x') as f:json.dump(r,f)
    print(uid,'PASS',flush=True)
for v,image in json.loads((base.parent/'audit25/images.json').read_bytes()).items():
    with volume() as cell:
        for mode in ['oom','compound','cancel','soak']:one(v,image,mode,cell)
