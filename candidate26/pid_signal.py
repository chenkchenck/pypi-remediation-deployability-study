"""Host-only wakeups. A poll event never counts as proof of PID exhaustion."""
import os
import select
import time


class Wakeup:
    def __init__(self,leaf,record):
        self.fd=None
        root=os.open(leaf,os.O_DIRECTORY|os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW)
        try:
            if os.fstat(root).st_ino!=record['leaf_inode']:
                raise RuntimeError('pid watch identity')
            self.fd=os.open('pids.events',os.O_RDONLY|os.O_CLOEXEC|os.O_NOFOLLOW,dir_fd=root)
        finally:
            os.close(root)
        try:
            self.poll=select.poll()
            self.poll.register(self.fd,select.POLLPRI|select.POLLERR)
            initial=os.pread(self.fd,4096,0).decode('ascii').strip()
            if initial!=record['admission_metrics']['pids.events']:
                raise RuntimeError('pid event during bootstrap')
            self.out=record['pid_wakeup']=dict(armed=time.monotonic(),initial=initial,
                leaf_inode=record['leaf_inode'],execution_id=record['execution_id'],
                container=record['container'],waits=0,short_waits=0)
        except BaseException:
            self.close()
            raise

    def wait(self,metrics):
        # Use the first notification only. The normal sampler still reads and
        # checks the leaf identity, counters and limits. No event is inferred.
        if 'mask' in self.out:
            time.sleep(.02)
            return
        burst=int(metrics['pids.current'])>=32
        self.out['waits']+=1
        self.out['short_waits']+=int(burst)
        ready=self.poll.poll(1 if burst else 20)
        if ready:
            (fd,mask),=ready
            if fd!=self.fd or mask&select.POLLNVAL or not mask&(select.POLLPRI|select.POLLERR|select.POLLHUP):
                raise RuntimeError('invalid pid wakeup')
            self.out.update(mask=mask,woke=time.monotonic())

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd=None
