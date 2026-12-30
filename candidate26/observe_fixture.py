"""Single-use synthetic cgroup teardown experiment. Never a production monitor."""
import hashlib,json,os,re,platform,subprocess as sp,time,uuid,sys,struct
from pathlib import Path
from retention_probe import docker,need
from accounting_inventory import WIDTH,inspect

def layout(raw):
    _,_,_,base,off,size,so,ss=struct.unpack_from('<HBBIIIII',raw)
    names=raw[base+so:]
    def name(x):return names[x:names.index(0,x)].decode('ascii')
    offsets={}
    enums={}
    i=base+off
    while i<base+off+size:
        n,info,_=struct.unpack_from('<III',raw,i)
        k=(info>>24)&31
        count=info&65535
        i+=12
        if k==4 and name(n) in ('mem_cgroup','pids_cgroup'):
            for j in range(i,i+12*count,12):
                member,_,bits=struct.unpack_from('<III',raw,j)
                if name(member)=='css':
                    need(bits%8==0,'css alignment')
                    offsets[name(n)]=bits//8
        if k==6:
            for j in range(i,i+8*count,8):
                member,value=struct.unpack_from('<II',raw,j)
                if name(member) in ('MEMCG_OOM','MEMCG_OOM_KILL','PIDS_MAX'):
                    enums[name(member)]=value
        i+=WIDTH[k]*(count if k in (4,5,6,13,15,19) else 1)
    return offsets,enums

def program(inode,offsets,enums):
    need(type(inode) is int and inode>0,'inode')
    m,p=offsets['mem_cgroup'],offsets['pids_cgroup']
    oom,kill=enums['MEMCG_OOM'],enums['MEMCG_OOM_KILL']
    need(0<=m<65536 and 0<=p<65536 and 0<=oom<kill<32,'layout')
    # PIDs v2 has a single max event. Validate against pids.events.
    return f"""
tracepoint:syscalls:sys_enter_getpid
/cgroup == {inode} && !@selected/
{{
  @serial = ((struct task_struct *)curtask)->cgroups->dfl_cgrp->self.serial_nr;
  @selected = 1;
  printf("BOUND %llu\\n", @serial);
}}
kprobe:mem_cgroup_css_free
/@selected && @serial && ((struct cgroup_subsys_state *)arg0)->cgroup->self.serial_nr == @serial/
{{
  $m = (struct mem_cgroup *)(arg0 - {m});
  printf("MEM %llu %llu %llu %llu\\n", @serial, $m->memory.watermark,
         $m->memory_events[{oom}].counter, $m->memory_events[{kill}].counter);
  @mem = @mem + 1;
}}
kprobe:pids_css_free
/@selected && @serial && ((struct cgroup_subsys_state *)arg0)->cgroup->self.serial_nr == @serial/
{{
  $p = (struct pids_cgroup *)(arg0 - {p});
  printf("PID %llu %llu\\n", @serial, $p->events[0].counter);
  @pid = @pid + 1;
}}
interval:s:1 /@mem && @pid/ {{ exit(); }}
END {{ printf("END %llu %llu\\n", @mem, @pid); clear(@serial); clear(@selected); clear(@mem); clear(@pid); }}
"""

def command(*args):
    return sp.check_output(args,text=True,timeout=10).strip()

def main(out):
    need(os.getuid()!=0 and os.environ['GITHUB_RUN_ATTEMPT']=='1','fixture scope')
    raw=Path('/sys/kernel/btf/vmlinux').read_bytes()
    meta=inspect(raw)
    out.update(scope='synthetic-only',launch_authorized=False,terminal='INCONCLUSIVE',
               run=os.environ['GITHUB_RUN_ID'],commit=os.environ['GITHUB_SHA'],attempt=1,
               kernel=platform.release(),btf=meta,tool=command('/usr/bin/bpftrace','--version'),
               page=os.sysconf('SC_PAGE_SIZE'),cases=[])
    offsets,enums=layout(raw)
    out['enums']=enums
    need({'mem_cgroup_css_free','pids_css_free'}<=set(meta['callbacks']),'callbacks')
    image=json.loads(Path('audit25/images.json').read_bytes())['3.11']
    out['image']=image
    docker('pull','--platform=linux/amd64',image)
    for mode in ('control','exit137','pids','oom'):
        row=dict(mode=mode)
        out['cases'].append(row)
        trial(row,image,mode,offsets,enums)

def trial(row,image,mode,offsets,enums):
    code="""import os,time,signal,sys
go=False
def ready(*a):
    global go
    go=True
signal.signal(signal.SIGUSR1,ready)
print('ready',flush=True)
for _ in range(900):
    os.getpid()
    if go:break
    time.sleep(.05)
else:sys.exit(51)
mode=sys.argv[1]
if mode=='exit137':sys.exit(137)
if mode=='oom':x=bytearray(160*1024*1024)
if mode=='pids':
    kids=[]
    try:
        for i in range(19):
            pid=os.fork()
            if not pid:
                time.sleep(.8)
                os._exit(0)
            kids.append(pid)
    except BlockingIOError:print('limited',flush=True)
    for pid in kids:os.waitpid(pid,0)
"""
    name='s2-'+uuid.uuid4().hex
    proc=None
    cid=None
    try:
        cid=docker('run','-d','--platform=linux/amd64','--name',name,'--network=none','--read-only',
                   '--cap-drop=ALL','--user=65534:65534','--security-opt=no-new-privileges',
                   '--pids-limit=16','--cpus=2','--memory=128m','--memory-swap=128m',
                   image,'python','-IB','-c',code,mode)
        row['id']=cid
        info=json.loads(docker('inspect',cid))[0]
        pid=info['State']['Pid']
        path=Path(f'/proc/{pid}/cgroup').read_text().strip()
        need(path.startswith('0::/') and cid in path and info['Id']==cid,'binding')
        leaf=Path('/sys/fs/cgroup')/path[4:]
        inode=row['inode']=leaf.stat().st_ino
        need(str(pid) in (leaf/'cgroup.procs').read_text().split(),'membership')
        row['before']={k:(leaf/k).read_text() for k in ['memory.peak','memory.events','pids.events','memory.max','pids.max']}
        need(int(row['before']['memory.max'])==134217728 and int(row['before']['pids.max'])==16,'limits')
        script=program(inode,offsets,enums)
        row['script_sha256']=hashlib.sha256(script.encode()).hexdigest()
        with open(mode+'.log','x') as log:
            proc=sp.Popen(['sudo','-n','/usr/bin/timeout','-s','INT','-k','5','45',
                           '/usr/bin/bpftrace','-q','-B','line','-e',script],
                           stdout=log,stderr=sp.STDOUT,stdin=sp.DEVNULL)
        for _ in range(200):
            if re.search(r"^BOUND [1-9][0-9]*$",Path(mode+".log").read_text(),re.M) or proc.poll() is not None:break
            time.sleep(.1)
        need(proc.poll() is None and re.search(r"^BOUND [1-9][0-9]*$",Path(mode+".log").read_text(),re.M),'observer unavailable')
        need(leaf.stat().st_ino==inode and docker('logs',cid)=='ready','release')
        docker('kill','--signal=USR1',cid)
        row['exit']=int(docker('wait',cid))
        row['oom']=json.loads(docker('inspect','--format','{{json .State.OOMKilled}}',cid))
        row['payload']=docker('logs',cid)
    finally:
        try:
            if cid:docker('rm','-f',cid)
            row['removed']=not docker('ps','-aq','--filter','name=^/'+name+'$')
        finally:
            if proc is not None:
                row['observer_exit']=proc.wait(timeout=55)
                row['log']=Path(mode+'.log').read_text()
    need(row['removed'] and not leaf.exists() and row['observer_exit']==0,'teardown')
    need('END 1 1' in row['log'],'incomplete events')

if __name__=='__main__':
    out={}
    try:main(out)
    finally:
        with open('observation.json','x') as f:json.dump(out,f,indent=2)
