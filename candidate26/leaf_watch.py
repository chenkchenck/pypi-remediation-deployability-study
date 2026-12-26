"""Observe cgroup v2 depopulation before removal, without a target-side helper."""
import errno
import os
import select
import threading
import time
from contextlib import ExitStack

FILES = ('cgroup.events','memory.events','pids.events','pids.current')
GONE = (errno.ENODEV,errno.ENOENT,errno.ESRCH)


def read(fd):
    data = os.pread(fd,4096,0)
    if not 0 < len(data) < 4096:
        raise ValueError('incomplete cgroup file')
    return data.decode('ascii').strip()


def populated(text):
    pairs=[row.split() for row in text.splitlines()]
    values=dict(pairs)
    if len(values)!=len(pairs) or values.get('populated') not in ('0','1'):
        raise ValueError('population encoding')
    return values['populated']=='1'


def capture(fds,out):
    out['woke']=time.monotonic()
    out['empty_before']=read(fds['cgroup.events'])
    if populated(out['empty_before']):
        raise ValueError('unexpected live notification')
    # cgroup.events can report depopulation before pids.current drops.
    # Preserve every nonzero observation and never call it a terminal sample.
    # This is a separate, provisional reading. It is not the drained sample.
    # Pin partially read evidence too if kernfs disappears between reads.
    out['early']={}
    for name in ('memory.events','pids.events'):
        out['early'][name]=read(fds[name])
    out['early_at']=time.monotonic()
    out['pending']=[]
    # A depopulated leaf can still account the last exiting task. A
    # scheduler sleep here can outlast kernfs. Give the first few reads
    # a bounded fast path; never turn a notification into a zero count.
    for index in range(100):
        value=read(fds['pids.current'])
        if value=='0':
            break
        if not value.isdecimal() or int(value)<=0:
            raise ValueError('invalid pids.current')
        now=time.monotonic()
        out['pending'].append(dict(at=now,pids=value))
        if index>=32 or now-out['early_at']>=.0001:
            time.sleep(.0002)
        elif index>=16:
            # Yield after the same 16 immediate retries. Do not request
            # a fixed 200 us delay during the first 100 us. Even a
            # zero-delay yield may outlive the leaf; retain that loss.
            time.sleep(0)
    else:
        out['status']='unresolved_pids'
        return
    out['drained']=time.monotonic()
    out['metrics']={}
    for name in FILES[1:]:
        out['metrics'][name]=read(fds[name])
    out['empty_after']=read(fds['cgroup.events'])
    if populated(out['empty_after']) or out['metrics']['pids.current']!='0':
        raise ValueError('leaf not empty')
    out['sampled']=time.monotonic()
    out['status']='observed_empty'


def after_drain(fd,record,name='drain_peak'):
    """One extra observation, never proof of the value at removal."""
    point=record[name]={k:record[k] for k in ('leaf_inode','execution_id','container')}
    point['started']=time.monotonic()
    try:
        raw=read(fd)
        if not raw.isascii() or not raw.isdecimal() or str(int(raw))!=raw:
            raise ValueError('peak encoding')
        point.update(status='observed',raw=raw)
    except OSError as exc:
        if exc.errno not in GONE:
            raise
        point.update(status='unavailable',errno=exc.errno)
    finally:
        point['finished']=time.monotonic()


class Watch:
    def __init__(self,leaf,record):
        self.leaf=leaf
        self.record=record
        record["peak_protocol"]="post-drain-v1"
        self.stop=threading.Event()
        self.thread=None
        self.out=record['leaf_watch']=dict(status='arming',leaf_inode=record['leaf_inode'],
            container=record['container'],execution_id=record['execution_id'])

    def start(self):
        ready=threading.Event()
        def run():
            out=self.out
            try:
                with ExitStack() as stack:
                    def opened(name,flags,**kwargs):
                        fd=os.open(name,flags|os.O_NOFOLLOW|os.O_CLOEXEC,**kwargs)
                        stack.callback(os.close,fd)
                        return fd
                    root=opened(self.leaf,os.O_DIRECTORY|os.O_RDONLY)
                    if os.fstat(root).st_ino!=out['leaf_inode']:
                        raise ValueError('watch identity')
                    fds={k:opened(k,os.O_RDONLY,dir_fd=root) for k in FILES}
                    peak=opened('memory.peak',os.O_RDONLY,dir_fd=root)
                    poll=select.poll()
                    poll.register(fds['cgroup.events'],select.POLLPRI|select.POLLERR)
                    out['initial']=read(fds['cgroup.events'])
                    if not populated(out['initial']):
                        raise ValueError('watch missed bootstrap')
                    out.update(status='armed',armed=time.monotonic())
                    ready.set()
                    while not self.stop.is_set():
                        events=poll.poll(50)
                        if events:
                            out['mask']=events[0][1]
                            capture(fds,out)
                            if out['status']=='observed_empty':
                                after_drain(peak,self.record)
                            return
                    out['status']='no_notification'
            except Exception as exc:
                gone=isinstance(exc,OSError) and exc.errno in GONE and 'armed' in out
                out.update(status='unavailable' if gone else 'failed',error=str(exc),
                           errno=getattr(exc,'errno',None),failed_at=time.monotonic())
            finally:
                ready.set()
        self.thread=threading.Thread(target=run,daemon=True)
        self.thread.start()
        if not ready.wait(2) or self.out['status']!='armed':
            raise RuntimeError('leaf watch admission')

    def finish(self):
        if self.thread is None:
            return
        self.stop.set()
        self.thread.join(1)
        if self.thread.is_alive() or self.out['status'] not in ('observed_empty','unavailable','no_notification','unresolved_pids'):
            raise RuntimeError('leaf watch failure')
