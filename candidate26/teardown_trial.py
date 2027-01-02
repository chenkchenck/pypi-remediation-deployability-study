"""Disposable Runner only. One denied fork on an isolated trusted synthetic PID 1."""
import json,os,platform,re,subprocess as sp,tempfile,time,uuid
from pathlib import Path
from contextlib import ExitStack
from retention_probe import need,docker
from scope26 import hierarchy
from check_types import digest,run as compare_types

CODE="""import os,time,signal,sys
phase=0
def move(*args):
    global phase
    phase+=1
signal.signal(signal.SIGUSR1,move)
print('ready',flush=True)
for n in range(1200):
    os.getpid()
    if phase:break
    time.sleep(.05)
else:raise SystemExit(41)
try:
    pid=os.fork()
except BlockingIOError:
    print('limited',flush=True)
else:
    if pid==0:os._exit(42)
    os.waitpid(pid,0)
    raise SystemExit(43)
for n in range(200):
    if phase==2:break
    time.sleep(.05)
else:raise SystemExit(44)
if sys.argv[1]=="oom":x=bytearray(192*1024*1024)
"""
def point(leaf,inode,pid):
    need(leaf.stat().st_ino==inode and (leaf/'cgroup.procs').read_text()==str(pid)+'\n','membership')
    return {k:(leaf/k).read_text() for k in ('pids.max','pids.current','pids.events','pids.events.local',
                                              'memory.peak','memory.events','memory.max','memory.stat')}

def check(out):
    need(out['mode'] in ('control','oom'),'fixture mode')
    expected=out['mode']=='oom'
    need(out['removed'] is True and out['absent'] is True and out['exit']==(137 if expected else 0)
         and out['reader_exit']==0 and out['oom'] is expected,'teardown')
    lines=out['reader'].splitlines()
    need(len(lines)==2 and re.fullmatch('BOUND [1-9][0-9]*',lines[0])
         and re.fullmatch('FINAL( [0-9]+){25}',lines[1]),'complete transcript')
    values=list(map(int,lines[1].split()[1:]))
    serial,bound,pids,maximum,local,failed,mem,pages,oom,killed,errors=values[:11]
    offline,peak,attempts,victims,usage,offline_ns,free_ns=values[11:18]
    need(values[18]>0 and values[19]==out["inode"],"PID time or leaf")
    need(serial==int(lines[0].split()[1]) and bound==1 and errors==0,'binding')
    need(pids==1 and maximum==local==failed==1,'pid callback')
    need(offline==1 and 0<peak<2**52 and usage<=peak and offline_ns>0,'offline callback')
    need((attempts>0)==expected and (victims>0)==expected,'offline events')
    for n,key in enumerate(('before','after')):
        point=out[key]
        need(point['pids.events']==point['pids.events.local']==f'max {n}\n'
             and point['pids.max']==point['pids.current']=='1\n','pid live')
        need(point['memory.max']=='134217728\n' and 0<int(point['memory.peak'])<=peak*out['page'],'memory live')
    need(int(out['before']['memory.peak'])<=int(out['after']['memory.peak']),'peak rollback')

    need(mem==1 and free_ns>=offline_ns and peak<=pages<2**52,'memory callback')
    need((oom,killed)==(attempts,victims),'late event change')

def reader_window(out):
    lines=out['reader_raw'].splitlines()
    need(len(lines)==3 and re.fullmatch(r'WINDOW [1-9][0-9]* [1-9][0-9]* [1-9][0-9]*',lines[1]),'reader window')
    armed,closing,detached=map(int,lines[1].split()[1:])
    need(armed<=out['bound_ns']<closing<=detached<=out['joined_ns'],'reader lifetime')
    need(lines[0]==out['binding'] and re.fullmatch(r'FINAL( [0-9]+){25}',lines[2]),'reader transcript')
    counters=list(map(int,lines[2].split()[1:]))
    for seen,stamp in ((counters[2],counters[18]),(counters[11],counters[16]),(counters[6],counters[17])):
        need((seen==0 and stamp==0) or (seen==1 and armed<stamp<=closing),'callback outside links')
    return dict(armed_ns=armed,closing_ns=closing,detached_ns=detached),lines[0]+'\n'+lines[2]+'\n'

def release_pipe(out,proc,stack):
    with proc.stdin as pipe:
        if hasattr(stack,'cell_released_ns'):
            need(proc.poll() is None,'observer exited before teardown')
            out['cell_released_ns']=stack.cell_released_ns
            out['signal_ns']=time.monotonic_ns()
            pipe.write(b'D')

def collect(out,proc,log):
    try:
        out['reader_exit']=proc.wait(timeout=56)
    finally:
        out['reader_raw']=log.read_text()
        out['joined_ns']=time.monotonic_ns()
    if out['reader_exit']==0 and 'binding' in out:
        out['link_window'],out['reader']=reader_window(out)
    else:
        out['reader']=out['reader_raw']

def ordered(cases):
    need([c['mode'] for c in cases]==['control','control','oom'],'case plan')
    for key in ('id','inode','binding','execution_id'):
        need(len({c[key] for c in cases})==len(cases),'reused '+key)
    prior=0
    for c in cases:
        need(prior<c['start_ns']<c['bound_ns']<c['released_ns']<c['clean_ns']<=c['joined_ns'],'overlap')
        need(c['removed'] is True and c['absent'] is True and c['reader_exit']==0,'cleanup')
        need(c['reader'].splitlines()[0]==c['binding'],'binding substitution')
        # bpf_ktime_get_ns and Python monotonic_ns use host CLOCK_MONOTONIC.
        # Deletion can precede the callback. Only the detached reader is an upper bound.
        transcript=c['reader'].splitlines()
        need(len(transcript)==2 and re.fullmatch('FINAL( [0-9]+){25}',transcript[1]),'transcript')
        nums=list(map(int,transcript[1].split()[1:]))
        need(c['binding']==f'BOUND {nums[0]}' and nums[0]>0,'serial')
        need(c["released_ns"]<nums[18]<=c["joined_ns"] and nums[19]==c["inode"],"callback window")
        offline_ns,free_ns=nums[16:18]
        need(c['released_ns']<offline_ns<=c['joined_ns'] and
             ((nums[6]==0 and free_ns==0) or
              (nums[6]==1 and offline_ns<=free_ns<=c['joined_ns'])),'callback window')
        need(c['mount']==cases[0]['mount'] and c['image']==cases[0]['image']
             and c['image_id']==cases[0]['image_id'],'baseline')
        prior=c['clean_ns']

def prepare(out,root):
    src=Path(__file__).resolve().parent
    abi=out['abi']={}
    compare_types(abi,root)
    need(all(abi['enums'].get(k)==v for k,v in dict(PIDCG_MAX=0,PIDCG_FORKFAIL=1,MEMCG_LOW=0,MEMCG_HIGH=1,MEMCG_MAX=2,MEMCG_OOM=3,MEMCG_OOM_KILL=4,MEMCG_OOM_GROUP_KILL=5,MEMCG_SOCK_THROTTLED=9).items()),'enum')
    need({'pids_current_read','pids_css_free','mem_cgroup_css_free','mem_cgroup_css_offline'}<=set(abi['btf']['callbacks']),'callbacks')
    sp.run(['gcc','-Wall','-Werror',src/'teardown_reader.c','-l:libbpf.so.1','-o','reader'],check=True,cwd=root)
    out['reader_sha256']=digest(root/'reader')

def bind(out,root,stack,leaf,inode,*,cell=False,cold=False):
    seconds='230' if cell else '50'
    if cold:
        from cell_window import READER
        need(cell and hasattr(stack,'cold_start_ns'),'cold observer scope')
        out['observer_seconds']=READER
        seconds=str(READER)
    src=Path(__file__).resolve().parent
    out['host_reader']=os.getpid()
    need(type(inode) is int and inode>0 and leaf.stat().st_ino==inode,'pinned leaf')
    # Normalize only build paths, preserving the original program and debug information.
    with (root/'teardown.bpf.c').open('xb') as f:
        f.write((src/'teardown.bpf.c').read_bytes())
    sp.run(['clang','-O2','-g','-fdebug-compilation-dir=.',f'-fdebug-prefix-map={root}=.',
            '-target','bpfel','-Wno-unknown-attributes','-Wno-visibility',
            '-I.',f'-DHOST_READER={os.getpid()}ULL',f'-DFIXTURE_ID={inode}ULL','-c','teardown.bpf.c','-o','fixture.o'],cwd=root,check=True)
    out['fixture_sha256']=digest(root/'fixture.o')
    log=root/'output'
    if cell:need(os.geteuid()==0 and out.get('scope')=='synthetic-only','host only')
    with log.open('x') as stream:
        proc=sp.Popen([*(['sudo','-n'] if os.geteuid()!=0 else []),'/usr/bin/timeout','-k','3',seconds,str(root/'reader'),*(['--cell'] if cell else [])],cwd=root,
                      stdin=sp.PIPE if cell else sp.DEVNULL,stdout=stream,stderr=sp.STDOUT)
    stack.callback(collect,out,proc,log)
    if cell:stack.callback(release_pipe,out,proc,stack)
    for _ in range(100):
        need(leaf.stat().st_ino==inode and (leaf/'pids.current').read_text()=='1\n','host read')
        if proc.poll() is not None or log.read_text().startswith('BOUND '):break
        time.sleep(.1)
    need(proc.poll() is None and re.fullmatch('BOUND [1-9][0-9]*\n',log.read_text()),'binding')
    out['binding']=log.read_text().strip()
    out['bound_ns']=time.monotonic_ns()
    return proc

def trial(out,root,stack):
    src=Path(__file__).resolve().parent
    out['mount']=hierarchy()
    out['page']=os.sysconf('SC_PAGE_SIZE')
    prepare(out,root)
    image=out['image']=json.loads(Path('audit25/images.json').read_bytes())['3.11']
    docker('pull','--platform=linux/amd64',image)
    iid=out['image_id']=docker('image','inspect','--format','{{.Id}}',image)
    out['execution_id']=uuid.uuid4().hex
    token='s2-single-'+out['execution_id']
    out['start_ns']=time.monotonic_ns()
    proc=None
    cid=None
    try:
        cid=out['id']=docker('run','-d','--name',token,'--platform=linux/amd64','--network=none',
                              '--user=65534:65534','--cap-drop=ALL','--read-only','--ipc=none',
                              '--security-opt=no-new-privileges','--pids-limit=1','--cpus=2',
                              '--memory=128m','--memory-swap=128m',image,'python','-IB','-c',CODE,out['mode'])
        info=json.loads(docker('inspect',cid))[0]
        host=info['HostConfig']
        need(info['Id']==cid and info['Image']==iid and not info['Mounts'] and not host['Privileged']
             and host['NetworkMode']=='none' and host['ReadonlyRootfs'] and host['CapDrop']==['ALL']
             and info['Config']['User']=='65534:65534','docker binding')
        pid=info['State']['Pid']
        path=Path(f'/proc/{pid}/cgroup').read_text().strip()
        need(path.startswith('0::/') and cid in path and '\n' not in path,'path')
        leaf=Path('/sys/fs/cgroup')/path[4:]
        inode=out['inode']=leaf.stat().st_ino
        out['before']=point(leaf,inode,pid)
        need(out['before']['pids.max']=='1\n' and out['before']['pids.events']=='max 0\n','limits')
        proc=bind(out,root,stack,leaf,inode)
        need(docker('logs',cid)=='ready' and hierarchy()==out['mount'],'release')
        out['released_ns']=time.monotonic_ns()
        docker('kill','--signal=USR1',cid)
        for _ in range(20):
            if docker('logs',cid)=='ready\nlimited':break
            time.sleep(.1)
        else:raise RuntimeError('denial missing')
        out['after']=point(leaf,inode,pid)
        docker('kill','--signal=USR1',cid)
        out['exit']=int(docker('wait',cid))
        out['oom']=json.loads(docker('inspect','--format','{{json .State.OOMKilled}}',cid))
    finally:
        ids=docker('ps','-aq','--no-trunc','--filter','name=^/'+token+'$')
        if ids:
            need(ids==cid,'cleanup identity')
            docker('rm','-f',cid)
        out['removed']=not docker('ps','-aq','--filter','name=^/'+token+'$')
    try:leaf.stat()
    except FileNotFoundError:out['absent']=True
    need(hierarchy()==out['mount'],'mount changed')
    need(out['removed'] and out.get('absent') and out['oom'] is (out['mode']=='oom')
         and out['exit']==(137 if out['oom'] else 0),'container cleanup')
    out['clean_ns']=time.monotonic_ns()
    out['pending_at_cleanup']=proc.poll() is None

if __name__=='__main__':
    need(os.getuid()!=0 and os.environ['GITHUB_RUN_ATTEMPT']=='1' and platform.machine()=='x86_64','scope')
    out=dict(commit=os.environ['GITHUB_SHA'],run=os.environ['GITHUB_RUN_ID'],attempt=1,kernel=platform.release(),
             scope='synthetic-only',terminal='INCONCLUSIVE',production_eligible=False)
    try:
        out['cases']=[]
        with ExitStack() as readers:
            for mode in ('control','control','oom'):
                row={'mode':mode}
                out['cases'].append(row)
                directory=readers.enter_context(tempfile.TemporaryDirectory())
                trial(row,Path(directory),readers)
        ordered(out['cases'])
        for row in out['cases']:
            try:
                check(row)
            except RuntimeError as exc:
                row['error']=str(exc)
            else:
                row['single_case_verified']=True
        need(all(row.get('single_case_verified') is True for row in out['cases']),'missing final callback')
    finally:
        with open('trial.json','x') as f:json.dump(out,f,indent=2)
