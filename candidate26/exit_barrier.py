"""Stop sampling an already drained leaf only with an independent host PID exit."""
import os
import select
import time

class ExitBarrier:
    def __init__(self,record):
        self.fd=os.pidfd_open(record['bootstrap_pid'])
        try:
            self.poll=select.poll()
            self.poll.register(self.fd,select.POLLIN)
            if self.poll.poll(0):
                raise RuntimeError('bootstrap already exited')
            self.evidence=record['exit_barrier']=dict(pid=record['bootstrap_pid'],
                container=record['container'],execution_id=record['execution_id'],
                leaf_inode=record['leaf_inode'],armed=time.monotonic())
        except BaseException:
            self.close()
            raise

    def drained(self,record):
        w=record['leaf_watch']
        if w['status']!='observed_empty':
            return False
        if not all(w[k]==self.evidence[k]==record[k] for k in ('container','execution_id','leaf_inode')):
            raise RuntimeError('exit identity')
        ready=self.poll.poll(0)
        if not ready:
            return False
        (fd,mask),=ready
        if fd!=self.fd or mask not in (select.POLLIN,select.POLLIN|select.POLLHUP):
            raise RuntimeError('invalid pidfd notification')
        self.evidence.update(mask=mask,observed=time.monotonic())
        return True

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd=None
