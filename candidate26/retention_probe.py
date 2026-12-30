"""Read-only host test of open cgroup files over Docker teardown. Synthetic only."""
import errno,json,os,platform,subprocess,time,uuid
from pathlib import Path
from contextlib import ExitStack

FILES=('memory.peak','memory.events','pids.events','cpu.stat')
def need(ok,msg):
    if not ok:raise RuntimeError(msg)

def docker(*args):
    return subprocess.check_output(['docker',*args],text=True,timeout=60).strip()

def sample(handles):
    values={}
    for name,f in handles.items():
        start=time.monotonic_ns()
        try:
            raw=os.pread(f.fileno(),16384,0)
        except OSError as err:
            values[name]=dict(error=errno.errorcode[err.errno],begin=start,end=time.monotonic_ns())
        else:
            values[name]=dict(raw=raw.decode('ascii'),begin=start,end=time.monotonic_ns())
    return values

def run(out):
    image=json.loads(Path('audit25/images.json').read_bytes())['3.11']
    token='s2-probe-'+uuid.uuid4().hex
    need(os.environ['GITHUB_RUN_ATTEMPT']=='1' and os.getuid()!=0,'scope')
    out.update(synthetic=True,production_eligible=False,terminal='INCONCLUSIVE',
               commit=os.environ['GITHUB_SHA'],run=os.environ['GITHUB_RUN_ID'],attempt=1,
               image=image,kernel=platform.release(),btf_visible=Path('/sys/kernel/btf/vmlinux').is_file(),
               container_name=token)
    docker('pull','--platform=linux/amd64',image)
    iid=docker('image','inspect','--format','{{.Id}}',image)
    out['image_id']=iid
    # The only payload is a constant interpreter program. No mounts or inherited secrets.
    code="import time; x=bytearray(2**20); print('ready',flush=True); time.sleep(6)"
    with ExitStack() as stack:
        try:
            cid=docker('run','-d','--name',token,'--platform=linux/amd64','--network=none',
                       '--user=65534:65534','--cap-drop=ALL','--security-opt=no-new-privileges',
                       '--read-only','--pids-limit=128','--cpus=2','--memory=4g','--memory-swap=4g',
                       image,'python','-IB','-c',code)
            out['id']=cid
            info=json.loads(docker('inspect',cid))[0]
            need(info['Image']==iid and info['Id']==cid and info['State']['Running'],'runtime')
            pid=info['State']['Pid']
            line=Path(f'/proc/{pid}/cgroup').read_text().strip()
            need(line.startswith('0::/') and cid in line and '\n' not in line,'leaf')
            leaf=Path('/sys/fs/cgroup')/line[4:]
            out['leaf']=str(leaf)
            out['inode']=leaf.stat().st_ino
            handles={n:stack.enter_context((leaf/n).open('rb',buffering=0)) for n in FILES}
            out['files']={n:os.fstat(f.fileno()).st_ino for n,f in handles.items()}
            need(len(set(out['files'].values()))==4 and str(pid) in (leaf/'cgroup.procs').read_text().split(),'binding')
            out['live']=sample(handles)
            need(all(v.get('raw') for v in out['live'].values()),'positive control')
            need(docker('wait',cid)=='0' and docker('logs',cid)=='ready','workload')
            out['state']=json.loads(docker('inspect','--format','{{json .State}}',cid))
            out['exit']=sample(handles)
        finally:
            ids=docker('ps','-aq','--no-trunc','--filter','name=^/'+token+'$')
            if ids:
                need(ids==out.get('id'),'cleanup identity')
                docker('rm','-f',ids)
            out['removed']=not docker('ps','-aq','--filter','name=^/'+token+'$')
            need(out['removed'],'cleanup')
        try:leaf.stat()
        except FileNotFoundError:out['absent_ns']=time.monotonic_ns()
        else:raise RuntimeError('still present')
        out['after']=sample(handles)
        need(all('raw' in v or v.get('error') in ('ENOENT','ENODEV','ESRCH')
                 for v in out['after'].values()),'read error')

if __name__=='__main__':
    out={}
    try:run(out)
    finally:
        with open('retention.json','x') as f:json.dump(out,f,indent=2)
