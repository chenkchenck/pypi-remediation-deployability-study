"""Disposable CI, trusted synthetic input only. Never dispatches a production job."""
import os,re,socket,subprocess as sp,sys
from contextlib import ExitStack
from pathlib import Path
base=Path(__file__).resolve().parent
sys.path[:0]=[str(base),str(base/'host/candidate26')]
from snapshot import need

def locked(root):
    need(re.fullmatch('/var/tmp/stage2[A-Za-z0-9]{8}',str(root)) and root.resolve()==root
         and root.stat().st_uid==0 and root.stat().st_mode==0o40700,'host directory')

def private(sock,image,disk):
    import host_reader,cold_source
    need(host_reader.namespace('self')!=host_reader.namespace('1'),'no isolation')
    blobs={name:(base/'overlay'/name).read_bytes() for name in cold_source.FILES}
    def upstream(*args,timeout=10):
        return sp.check_output(['/usr/bin/docker','--host=unix:///run/docker.sock',*args],
                               timeout=timeout,text=True).strip()
    host_reader.supervise(sock,upstream,blobs)

def parent(image,disk):
    import host_reader
    need(host_reader.namespace('self')==host_reader.namespace('1'),'unexpected host')
    with ExitStack() as stack:
        a,b=socket.socketpair(socket.AF_UNIX,socket.SOCK_SEQPACKET)
        stack.enter_context(a)
        stack.enter_context(b)
        child=sp.Popen(['/usr/bin/unshare','--net','/usr/bin/python3','-ISB',__file__,image,str(disk),
                        '--cold-nine',str(b.fileno())],pass_fds=(b.fileno(),))
        b.close()
        try:
            host_reader.serve(a)
            need(child.wait(timeout=160)==0,'private supervisor')
        finally:
            if child.poll() is None:
                try:child.wait(timeout=20)
                except sp.TimeoutExpired:
                    child.terminate()
                    child.wait(timeout=15)

def main():
    from cold_schedule import CONFIG
    image,disk,mode,*fds=sys.argv[1:]
    disk=Path(disk)
    locked(base)
    locked(disk)
    need(base!=disk and os.geteuid()==0 and mode=='--cold-nine' and
         os.environ['GITHUB_JOB']=='trial' and os.environ['GITHUB_RUN_ATTEMPT']=='1'
         and os.environ['S2_COLD_LATE']=='1' and image==CONFIG[os.environ['FIXTURE_PYTHON']],'scope')
    if fds:
        fd,=fds
        sock=socket.socket(fileno=int(fd))
        sock.set_inheritable(False)
        sys.argv=sys.argv[:4]
        private(sock,image,disk)
    else:
        parent(image,disk)

if __name__=='__main__':main()
