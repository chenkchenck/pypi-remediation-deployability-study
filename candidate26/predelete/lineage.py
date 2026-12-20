"""Offline diagnostic. Pin the live payload's parent before releasing it."""
import os,select,hashlib
from pathlib import Path
from contextlib import contextmanager
from snapshot import need

@contextmanager
def live(pid):
    need(type(pid) is int and pid>1,'pid')
    fd=os.pidfd_open(pid)
    try:
        poll=select.poll()
        poll.register(fd,select.POLLIN)
        need(not poll.poll(0),'already dead')
        yield Path('/proc')/str(pid)
        need(not poll.poll(0),'exited during observation')
    finally:os.close(fd)

def relation(proc):
    fields=(proc/'stat').read_bytes().rsplit(b')',1)[1].split()
    return int(fields[1]),int(fields[19])

def parent_of(pid,cid):
    with live(pid) as child:
        ppid,birth=relation(child)
        with live(ppid) as parent:
            def identity():
                return (relation(parent),os.readlink(parent/'exe'),(parent/'cmdline').read_bytes(),
                        os.stat(parent/'exe').st_ino)
            before=identity()
            (_,start),exe,cmd,ino=before
            argv=cmd.rstrip(b'\0').split(b'\0')
            options=[i for i,x in enumerate(argv) if x in (b'-id',b'--id') or x.startswith((b'-id=',b'--id='))]
            need(len(options)==1,'ambiguous shim id')
            i=options[0]
            need(argv[i] in (b'-id',b'--id') and argv[i+1:i+2]==[cid.encode()],'shim target')
            h=hashlib.sha256()
            with open(parent/'exe','rb') as binary:
                for block in iter(lambda:binary.read(131072),b''):h.update(block)
            need(before==identity() and relation(child)==(ppid,birth),'process changed')
            return dict(pid=ppid,start=start,exe=exe,sha=h.hexdigest(),inode=ino,
                        boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                        argv_sha=hashlib.sha256(cmd).hexdigest(),cid=cid)
