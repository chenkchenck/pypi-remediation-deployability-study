"""Run only in disposable Actions VM. Host provisions each synthetic filesystem."""
import concurrent.futures,contextlib,hashlib,json,os,subprocess as sp,tempfile,time,uuid
from pathlib import Path
from runtime26 import observe,remove
base=Path(__file__).resolve().parent
config=(base/'config.json').read_bytes()
cfg=json.loads(config)
out=Path(os.environ['RUNNER_TEMP'])/'stress'
out.mkdir(exist_ok=True)
def cmd(*args):
    return sp.check_output(args,text=True).strip()
def space(p):
    s=os.statvfs(p)
    return [s.f_bavail*s.f_frsize,s.f_favail]
@contextlib.contextmanager
def volume():
    d=tempfile.mkdtemp()
    try:
        p=Path(d)
        mount=p/'volume'
        mount.mkdir()
        if space(p)[0]<2*cfg['volume_bytes']:raise RuntimeError('host reserve')
        cmd('fallocate','-l',str(cfg['volume_bytes']),p/'disk')
        cmd('mkfs.ext4','-q','-F','-m','0','-N',str(cfg['inodes']),p/'disk')
        cmd('sudo','mount','-o','loop,nosuid,nodev,noexec',p/'disk',mount)
        try:
            cell=mount/'cell'
            cmd('sudo','install','-d','-m','700','-o','65534','-g','65534',cell)
            yield cell
        finally:
            cmd('sudo','umount',mount)
    finally:
        if not os.path.ismount(p/'volume'):
            (p/'disk').unlink(missing_ok=True)
            (p/'volume').rmdir()
            p.rmdir()
def preflight(cell):
    # Model a constrained backing store on the disposable filesystem itself.
    before=space(cell.parent)
    path=cell.parent/'backing-test'
    cmd('sudo','install','-o',str(os.getuid()),'-m','600','/dev/null',path)
    try:
        result=sp.run(['fallocate','-l',str(cfg['volume_bytes']),path],capture_output=True,text=True)
        assert result.returncode!=0 and 'No space left on device' in result.stderr
    finally:
        cmd('sudo','unlink',path)
    assert space(cell.parent)==before
    print('bounded backing filesystem ENOSPC verified')

def run(cell,mode,v,index=0):
    uid=hashlib.sha256(f"{v}:{mode}:{index}".encode()).hexdigest()[:32]
    image=json.loads((base.parent/'audit25/images.json').read_text())[v]
    cid=cmd('docker','create','--read-only','--network=none','--cap-drop=ALL','--security-opt=no-new-privileges',
        '--user=65534:65534','--memory='+str(cfg['memory']),'--memory-swap='+str(cfg['memory']),
        '--pids-limit='+str(cfg['pids']),'--cpus=1','-v',str(cell)+':/scratch:rw',
        '-v',str(base/'probe.py')+':/probe.py:ro',image,'python','-B','/probe.py',mode)
    record=dict(execution_id=uid,stage=mode,key=['synthetic-'+uid,v,'linux/amd64'],image=image,
        fingerprint=hashlib.sha256(config).hexdigest(),host_before=space(cell.parent),host_disk=space(out),container=cid)
    start=time.monotonic()
    try:
        cmd('docker','start',cid)
        observe(cid,cell.parent,record,4 if mode=='timeout' else 40)
        state=json.loads(cmd('docker','inspect',cid))[0]['State']
        logs=cmd('docker','logs',cid)
        record.update(state=state,stdout=logs,run_id=os.environ['GITHUB_RUN_ID'],
                      attempt=os.environ['GITHUB_RUN_ATTEMPT'],commit=os.environ['GITHUB_SHA'],
                      cache_bytes=int(cmd('sudo','du','-sb',cell).split()[0]),elapsed=time.monotonic()-start,host_after=space(cell.parent))
        assert not state['Running'] and state['Pid']==0 and state['OOMKilled']==(mode=='oom')
        assert state['ExitCode']==(137 if mode in ['timeout','exit137','oom'] else 0)
        assert bool(record.get('timeout'))==(mode=='timeout')
        samples=[json.loads(x) for x in logs.splitlines()]
        first=samples[0]
        assert first['inodes']==cfg['inodes'] and first['bytes']<=cfg['volume_bytes']
        assert first['cgroup']['memory.max']==str(cfg['memory']) and first['cgroup']['pids.max']=='32'
        assert [first['free'],first['ifree']]==record['host_before']
        if mode in ['bytes','inodes']:
            limit=samples[1]
            assert limit['event']=='ENOSPC'
            assert limit['ifree']==0 if mode=='inodes' else limit['ifree']>0 and limit['free']<1048576
        if mode=='pids':assert samples[1]['event']=='pids_limit'
    finally:
        try:
            remove(cid,record)
            record['marker']=sp.run(['sudo','cat',cell/'marker'],capture_output=True,text=True).stdout
            # ext4 retains expanded directory blocks after unlinking its entries.
            cmd('sudo','find',cell,'-delete')
            cmd('sudo','install','-d','-m','700','-o','65534','-g','65534',cell)
            cmd('sync','-f',cell.parent)
            record['recovered']=space(cell.parent)
            assert record['recovered']==record['host_before']
            record['cleanup']=True
            if record['marker']!=mode:raise RuntimeError('marker missing or wrong')
        finally:
            (out/(uid+'.json')).write_text(json.dumps(record,indent=2))
def main():
    for v,image in json.loads((base.parent/'audit25/images.json').read_text()).items():
        cmd('docker','pull','--platform','linux/amd64',image)
        with volume() as a,volume() as b:
            preflight(a)
            with concurrent.futures.ThreadPoolExecutor(2) as pool:
                list(pool.map(lambda pair:run(*pair,v),[(a,'bytes'),(b,'inodes')]))
            for i,mode in enumerate(['normal','pids','timeout','exit137','oom','normal']):run(a,mode,v,int(i==5))
    print('24 synthetic containers PASS')
if __name__=='__main__':main()
