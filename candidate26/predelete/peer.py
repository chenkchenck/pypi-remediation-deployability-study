"""Host observation only. The trusted supervisor retains its child and pidfd."""
from contextlib import contextmanager
import os, socket, struct, ctypes, hashlib,time
from pathlib import Path
from backend import checked
from lineage import live, relation
from snapshot import need

def identity(path):
    s=path.lstat()
    return (s.st_dev,s.st_ino)

def process(proc):
    exe=proc/'exe'
    with exe.open('rb') as stream:
        sha=hashlib.file_digest(stream,'sha256').hexdigest()
    return dict(parent_start=list(relation(proc)),exe=os.readlink(exe),sha=sha,
                argv_sha=hashlib.sha256((proc/'cmdline').read_bytes()).hexdigest())

@contextmanager
def watch_socket(base,path):
    # Linux inotify. Watch the parent for name substitution and the endpoint
    # inode for attribute change, removal or move. Overflow/loss is fatal.
    libc=ctypes.CDLL(None,use_errno=True)
    fd=libc.inotify_init1(os.O_CLOEXEC|os.O_NONBLOCK)
    if fd<0:raise OSError(ctypes.get_errno(),'inotify init')
    try:
        self_events=0x004|0x400|0x800
        flags=0x02000000  # IN_DONT_FOLLOW
        parent=libc.inotify_add_watch(fd,os.fsencode(base),flags|self_events|0x3c0)
        leaf=libc.inotify_add_watch(fd,os.fsencode(path),flags|self_events)
        need(parent>=0 and leaf>=0 and parent!=leaf,'socket watch unavailable')
        def drain():
            for _ in range(32):
                try:raw=os.read(fd,65536)
                except BlockingIOError:return
                need(raw,'socket watch lost')
                offset=0
                while offset<len(raw):
                    wd,mask,_,length=struct.unpack_from('iIII',raw,offset)
                    offset+=16
                    need(offset+length<=len(raw),'short event')
                    name=raw[offset:offset+length].split(b'\0',1)[0]
                    offset+=length
                    need(wd==parent and not mask & ~0x400003c0 and name and
                         name!=os.fsencode(path.name),
                         f'socket event wd={wd} mask={mask:#x} name={name!r}')
            raise ValueError('socket event backlog')
        yield drain
    finally:os.close(fd)

@contextmanager
def observe_peer(base,child,expected,uid,gid,trace):
    """Never accept a PID or a digest supplied by the monitored socket."""
    need(not trace and child.poll() is None,'inactive peer')
    path=base/'containerd.sock'
    checked(base,uid)
    with live(child.pid) as proc, watch_socket(base,path) as drain:
        def probe():
            need(child.poll() is None,'peer ended')
            checked(base,uid)
            prior=identity(base),identity(path)
            with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as conn:
                conn.settimeout(1)
                conn.connect(str(path))
                cred=struct.unpack('iII',conn.getsockopt(socket.SOL_SOCKET,socket.SO_PEERCRED,12))
                need(cred==(child.pid,uid,gid),'unexpected peer credentials')
                snap=process(proc)
                need(snap['parent_start'][0]==os.getpid(),'supervisor mismatch')
                need(all(snap[k]==expected[k] for k in ('sha','exe','argv_sha')),'process pin')
                need(prior==(identity(base),identity(path)),'socket exchanged')
                return dict(files=[list(item) for item in prior],identity=snap,credentials=list(cred))
        trace.update(begin=time.monotonic_ns(),production_eligible=False)
        def barrier(stage):
            need('watch_failure' not in trace and 'end' not in trace,'closed watch')
            try:
                current=probe()
                need(current==trace['before'],'binding changed')
                instant=time.monotonic_ns()
                drain()
            except Exception as exc:
                trace.update(watch_failure=str(exc),failed_stage=stage)
                raise
            trace.setdefault('checks',[]).append([stage,instant])
            return current
        trace['before']=probe()
        try:
            drain()
        except Exception as exc:
            trace.update(watch_failure=str(exc),failed_stage='open')
            raise
        try:
            yield barrier
        finally:
            if 'watch_failure' not in trace:
                trace['after']=barrier('close')
                trace['end']=trace['checks'][-1][1]
