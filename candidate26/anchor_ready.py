"""Confirm the trusted anchor has reached its idle phase before target creation."""
import json
import time
from pathlib import Path

from runtime26 import cmd

MARKER='anchor-ready-v1'
PROGRAM="import time;print('anchor-ready-v1',flush=True);time.sleep(240)"


def require(ok, reason):
    if not ok:
        raise ValueError(reason)


def observe(leaf, record, key):
    a=record['anchor']
    info,=json.loads(cmd('docker','inspect',a))
    pid=info['State']['Pid']
    require(info['Id']==a and info['Config']['Image']==record['image'] and
            info['HostConfig']['CgroupParent']==record['parent'] and
            info['State']['Running'] is True and info['RestartCount']==0 and
            type(pid) is int and pid>1 and info['Path']=='python' and
            info['Args']==['-I','-S','-B','-c',PROGRAM], 'anchor runtime')
    data=record[key]=dict(pid=pid,container=a,started=info['State']['StartedAt'],
                          inode=leaf.stat().st_ino,at=time.monotonic(),members={})
    for name in ('cgroup.procs','cgroup.threads','pids.current','memory.events','pids.events'):
        data['members'][name]=(leaf/name).read_text().strip()
    data['path']=Path(f'/proc/{pid}/cgroup').read_text().strip()
    require(data['inode']==leaf.stat().st_ino and data['path']=='0::/'+record['parent']+'/docker-'+a+'.scope',
            'anchor membership')
    m=data['members']
    require(m['cgroup.procs']==m['cgroup.threads']==str(pid) and m['pids.current']=='1','anchor not alone')
    for file,events in [('memory.events',('oom','oom_kill')),('pids.events',('max',))]:
        pairs=[line.split() for line in m[file].splitlines()]
        values=dict(pairs)
        require(len(pairs)==len(values) and all(values[k]=='0' for k in events),'anchor startup event')
    if key=='anchor_final':
        require(all(data[k]==record['anchor_ready'][k] for k in
                    ('pid','container','started','inode','path')), 'anchor changed')


def wait_ready(leaf, record):
    # No target has been created. Never re-sample a failed admission.
    started=time.monotonic()
    log=record['anchor_boot']=[]
    for _ in range(20):
        line=cmd('docker','logs',record['anchor'])
        now=time.monotonic()
        log.append(dict(at=now,line=line))
        if now-started>5:
            break
        if line:
            require(line==MARKER,'anchor marker')
            observe(leaf,record,'anchor_ready')
            return
        time.sleep(.05)
    raise TimeoutError('anchor not ready')
