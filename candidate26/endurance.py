"""One maximum subshard of new isolated synthetic cells. No published package code."""
import signal,sys,hashlib
from cell26 import *
v=os.environ['VERSION']
image=json.loads((base.parent/'audit25/images.json').read_text())[v]
dest=Path(os.environ['RUNNER_TEMP'])/'observations'
dest.mkdir()
cancel='--cancel' in sys.argv
cmd('docker','pull','--platform','linux/amd64',image)
def interrupted(signum,frame):
    for sig in (signal.SIGINT,signal.SIGTERM):signal.signal(sig,signal.SIG_IGN)
    raise InterruptedError(signum)
for sig in (signal.SIGINT,signal.SIGTERM):signal.signal(sig,interrupted)
script="""import os,time,pathlib,hashlib,sys
p=pathlib.Path('/tmp')
assert os.getuid()==65534 and not list(p.iterdir()) and not list(pathlib.Path('/mnt/site').iterdir())
for i in range(int(sys.argv[1])):
    data=bytes(1048576)
    (p/str(i)).write_bytes(data)
    pathlib.Path('/mnt/site/temp').write_bytes(data)
    print(i,hashlib.sha256(data).hexdigest(),flush=True)
    time.sleep(1)
"""
start=time.monotonic()
count=193 if v=='3.13' else 4
for i in range(1 if cancel else count):
    r=dict(stage='endurance',synthetic=True,execution_id=f'{v}-{i}',python_version=v,image=image,
        commit=os.environ['GITHUB_SHA'],run_id=os.environ['GITHUB_RUN_ID'],attempt=os.environ['GITHUB_RUN_ATTEMPT'],
        fingerprint=fingerprint,started=time.monotonic()-start,accepted=False)
    try:
        with scratch(r) as root:
            execute(root,r,[image,'python','-B','-c',script,'140' if cancel else '19']).check_returncode()
            assert not cancel and len(r['stdout'].splitlines())==19 and not any(r['observed_delta'].values())
            assert r['removed'] and not r['state']['OOMKilled'] and r['cache_bytes']>=19*1048576
            assert len(r['samples'])>2 and max(b['t']-a['t'] for a,b in zip(r['samples'],r['samples'][1:]))<3
        assert r['cleanup'] and r['host_recovered'][0]>=policy['host_reserve']
        r['accepted']=True
    except BaseException as ex:
        r['error']=repr(ex)
        raise
    finally:
        r['ended']=time.monotonic()-start
        with (dest/f'{i:03}.json').open('x') as f:
            json.dump(r,f)
            f.flush()
            os.fsync(f.fileno())
    print(i,r['ended'],flush=True)
if count==193:assert time.monotonic()-start>=3600
