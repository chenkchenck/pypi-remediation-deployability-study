"""Trusted Linux host, synthetic proxies only. A daemon inventory alone cannot prove exit."""
import os,select,time,json
from pathlib import Path
from contextlib import contextmanager
from snapshot import need
from lineage import relation
from cold_seal import observe,absent,daemon


def bind_upstream(volume,peer):
    # The PID observed by the Docker daemon must identify the same process
    # monitored by the host pidfd, including across a container restart.
    live=volume['upstream']['live']
    need(type(live.get('pid')) is int and type(peer['pid']) is int and live['pid']>1
         and type(live['started']) is str and live['started']
         and live['engine']==peer['daemon']
         and all(live[k]==peer[k] for k in ('id','image','started','pid')),
         'upstream process')


def exited(mask):
    # A reaped Linux pidfd may also report HUP. ERR and NVAL are not proof.
    return type(mask) is int and mask in (select.POLLIN,select.POLLIN|select.POLLHUP)


def clean(state,started):
    return (state['StartedAt']==started and state['Status']=='exited'
            and type(state['Pid']) is int and state['Pid']==0
            and state['Running'] is state.get('Dead') is state['OOMKilled'] is False
            and state['Error']=='' and type(state['ExitCode']) is int and state['ExitCode']==0
            and type(state['FinishedAt']) is str and bool(state['FinishedAt']))


def stable(left,right):
    need(all(left[k]==right[k] for k in ('daemon','id','image','pid','started'))
         and left['at']<right['at'],'proxy changed')


@contextmanager
def monitor(cmd,cid,image):
    first=observe(cmd,cid,image)
    fd=os.pidfd_open(first['pid'])
    try:
        poll=select.poll()
        poll.register(fd,select.POLLIN)
        need(not poll.poll(0),'early exit')
        proc=Path('/proc')/str(first['pid'])
        ppid,birth=relation(proc)
        boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip()
        second=observe(cmd,cid,image)
        stable(first,second)
        need(not poll.poll(0) and relation(proc)==(ppid,birth),'proxy died')
        record=dict(first,boot=boot,birth=birth,ppid=ppid,confirmed=second['at'])
        yield record
        need('last_live' in record,'final liveness missing')
        events=poll.poll(5000)
        need(len(events)==1 and events[0][0]==fd and exited(events[0][1]),'proxy process remains')
        record['exit_seen']=time.monotonic_ns()
        record['poll_events']=events[0][1]
        need(daemon(cmd)==first['daemon'],'wrong daemon')
        info,=json.loads(cmd('inspect',cid))
        state=info['State']
        need(info['Id']==cid and info['Image']==image and info['RestartCount']==0
             and clean(state,first['started']),
             'unclean proxy exit')
        record['state']=state
        need(daemon(cmd)==first['daemon'],'wrong daemon')
        record['checked']=time.monotonic_ns()
    finally:os.close(fd)


def confirm_live(cmd,record):
    observed=observe(cmd,record['id'],record['image'])
    stable(record,observed)
    need(relation(Path('/proc')/str(record['pid']))==(record['ppid'],record['birth']),'process changed')
    record['last_live']=observed['at']


def removed(cmd,record):
    need('checked' in record and 'absent' not in record,'missing exit or replay')
    absent(cmd,record)
    record['absent']=time.monotonic_ns()


def validate(record,first_stage,last_stage):
    validate_interval(record,first_stage,last_stage,
                      Path('/proc/sys/kernel/random/boot_id').read_text().strip(),time.monotonic_ns())


def validate_interval(record,first_stage,last_stage,boot,deadline):
    state=record['state']
    need(record['boot']==boot
         and record['birth']>0 and record['pid']>1 and record['ppid']>0
         and exited(record['poll_events'])
         and record['at']<record['confirmed']<first_stage<last_stage<record['last_live']<record['exit_seen']
         <record['checked']<record['absent']<deadline,'proxy lifecycle')
    need(clean(state,record['started']),
         'proxy runtime')


def release(windows,schedule,commands,peers):
    """Call once from the host after acquisition retirement, while both pidfds are held."""
    from isolated_transfer import once,canonical,digest
    schedule.verify(schedule.volume,schedule.head['image'])
    windows.verify(schedule.doc)
    need(schedule.cursor==6 and windows.index==2 and not os.path.lexists(windows.control/'context')
         and len(peers)==2 and len({p['daemon'] for p in peers})==2,'shutdown order')
    need(not os.path.lexists(windows.control/'shutdown'),'shutdown replay')
    first=schedule.retired[4][4]
    last=schedule.retired[5][2]['at']
    for cmd,p in zip(commands,peers,strict=True):
        confirm_live(cmd,p)
        need(p['confirmed']<first<last<p['last_live'],'insufficient coverage')
    once(windows.control,'shutdown',canonical(dict(manifest=digest(windows.raw),action='stop')),host_readonly=True)
