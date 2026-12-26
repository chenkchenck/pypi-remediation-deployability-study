"""Synthetic host observer. POLLHUP triggers a read, never a resource conclusion."""
from contextlib import ExitStack
import os
import select
import threading
import time
from leaf_watch import FILES, GONE, read, populated, after_drain
from event_bounds import fields, unsigned


def observe(fds, out):
    # Preserve the last successful read if the scope is removed mid-snapshot.
    raw = out['raw'] = {}
    for key, source in [('before','cgroup.events'), ('tasks','pids.current'),
                        ('memory','memory.events'), ('pids','pids.events'),
                        ('remaining','pids.current'), ('after','cgroup.events')]:
        raw[key] = read(fds[source])
    out['finished'] = time.monotonic()
    for name in ('oom','oom_kill'):
        fields(raw['memory'])[name]
    fields(raw['pids'])['max']
    a,b = (populated(raw[k]) for k in ('before','after'))
    x,y = (unsigned(raw[k]) for k in ('tasks','remaining'))
    out['status'] = 'still_accounted' if a or b or x or y else 'empty_at_reap'


class ReapWatch:
    def __init__(self, leaf, record, barrier):
        self.stop = threading.Event()
        self.ready = threading.Event()
        self.record=record
        self.out = record['reap_watch'] = dict(execution_id=record['execution_id'],
            container=record['container'], leaf_inode=record['leaf_inode'],
            pid=record['bootstrap_pid'], status='opening', production_eligible=False)
        self.thread = threading.Thread(target=self.run,args=(leaf,barrier.fd),daemon=True)

    def start(self):
        self.thread.start()
        if not self.ready.wait(2) or self.out['status']!='armed':
            raise RuntimeError('reap observer admission')

    def run(self, leaf, original):
        out=self.out
        try:
            with ExitStack() as stack:
                def pin(fd):
                    stack.callback(os.close,fd)
                    return fd
                pidfd=pin(os.dup(original))
                flags=os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW
                root=pin(os.open(leaf,flags|os.O_DIRECTORY))
                if os.fstat(root).st_ino!=out['leaf_inode']:
                    raise ValueError('reap identity')
                fds={k:pin(os.open(k,flags,dir_fd=root)) for k in FILES}
                peak=pin(os.open("memory.peak",flags,dir_fd=root))
                out['inodes']={k:os.fstat(fd).st_ino for k,fd in fds.items()}
                poll=select.poll()
                poll.register(pidfd,select.POLLIN)
                out['initial']=read(fds['cgroup.events'])
                if poll.poll(0) or not populated(out['initial']):
                    raise ValueError('late reap admission')
                # Ignore POLLIN (exit, possibly zombie). POLLHUP is always
                # reported independently of the requested event mask.
                poll.modify(pidfd,0)
                out.update(armed=time.monotonic(),status='armed')
                self.ready.set()
                while True:
                    done=self.stop.is_set()
                    ready=poll.poll(0 if done else 25)
                    if ready:
                        out['woke']=time.monotonic()
                        if ready!=[(pidfd,select.POLLHUP)]:
                            raise ValueError('unexpected pidfd event')
                        out['mask']=select.POLLHUP
                        observe(fds,out)
                        if out["status"]=="empty_at_reap":
                            after_drain(peak,self.record,"reap_peak")
                        return
                    if done:
                        out.update(status='no_hup',finished=time.monotonic())
                        return
        except Exception as error:
            gone=isinstance(error,OSError) and error.errno in GONE and 'raw' in out
            out.update(status='unavailable' if gone else 'failed',error=str(error),
                       errno=getattr(error,'errno',None),failed_at=time.monotonic())
        finally:
            self.ready.set()

    def finish(self):
        self.stop.set()
        self.thread.join(1)
        if self.thread.is_alive() or self.out['status'] not in (
                'unavailable','no_hup','still_accounted','empty_at_reap'):
            raise RuntimeError('reap observer failure')
