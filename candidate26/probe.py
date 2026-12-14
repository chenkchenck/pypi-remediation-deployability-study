"""Only trusted synthetic load, run as uid 65534."""
import errno,json,os,socket,sys,time
from pathlib import Path
root=Path('/scratch')
mode=sys.argv[1]
assert os.getuid()==65534 and os.statvfs('/').f_flag & os.ST_RDONLY
assert [x[1] for x in socket.if_nameindex()]==['lo']
status=dict(x.split(':',1) for x in Path('/proc/self/status').read_text().splitlines())
assert int(status['CapEff'],16)==0 and int(status['NoNewPrivs'])==1
def sample(event):
    s=os.statvfs(root)
    fields=['memory.max','memory.peak','memory.events','cpu.max','pids.max','pids.current','pids.events']
    cg={k:Path('/sys/fs/cgroup',k).read_text().strip() for k in fields}
    mount=next(x for x in Path('/proc/self/mountinfo').read_text().splitlines() if x.split()[4]=='/scratch')
    assert ' - ext4 ' in mount and 'nosuid' in mount and 'nodev' in mount
    print(json.dumps(dict(event=event,mount=mount,bytes=s.f_blocks*s.f_frsize,free=s.f_bavail*s.f_frsize,
                          inodes=s.f_files,ifree=s.f_favail,cgroup=cg)),flush=True)
sample('start')
time.sleep(1)
assert not list(root.iterdir())
(root/'marker').write_text(mode)
if mode in ['bytes','inodes']:
    try:
        if mode=='bytes':
            with (root/'payload').open('wb',buffering=0) as f:
                for _ in range(64): f.write(bytes(1048576))
                os.fsync(f.fileno())
        else:
            for i in range(2048): (root/str(i)).touch()
    except OSError as error:
        assert error.errno==errno.ENOSPC
        sample('ENOSPC')
    else: raise RuntimeError('quota did not bind')
elif mode=='pids':
    children=[]
    try:
        for _ in range(40):
            pid=os.fork()
            if pid==0:
                time.sleep(5)
                os._exit(0)
            children.append(pid)
    except OSError as e:
        assert e.errno==errno.EAGAIN
        sample('pids_limit')
    else: raise RuntimeError('pid limit absent')
    finally:
        for pid in children:os.waitpid(pid,0)
elif mode=='oom':
    data=[]
    for _ in range(64):data.append(bytearray(4194304))
elif mode=='timeout':time.sleep(90)
elif mode=='exit137':sys.exit(137)
elif mode=='normal':time.sleep(1)
else:raise ValueError(mode)
sample('end')
