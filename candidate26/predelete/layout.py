"""Fixed diagnostic layout. The operator selects it before launching a daemon."""
import hashlib,re
from pathlib import Path
from snapshot import need

def parent(base,driver):
    need(re.fullmatch(r'stage2[A-Za-z0-9]{8}',base.name),'namespace')
    if driver=='cgroupfs':return base.name
    need(driver=='systemd','driver')
    return 'study'+hashlib.sha256(base.name.encode()).hexdigest()[:32]+'.slice'

def leaf(base,driver,cid):
    need(re.fullmatch('[0-9a-f]{64}',cid),'container id')
    name=parent(base,driver)
    return Path('/sys/fs/cgroup')/name/(cid if driver=='cgroupfs' else 'docker-'+cid+'.scope')

def target(base,cid):
    # Root-owned, single-use path; absence never selects a fallback.
    marker=base/'driver'
    data=marker.lstat()
    need(data.st_uid==0 and data.st_mode==0o100400 and data.st_nlink==1,'driver file')
    return leaf(base,marker.read_text(),cid)

def select(base,driver):
    import os
    parent(base,driver)
    # Create with final permissions. No chmod during the active watch.
    fd=os.open(base/'driver',os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    with os.fdopen(fd,'w') as stream:
        stream.write(driver)

def stage_name(uid):
    need(type(uid) is str and re.fullmatch('[0-9a-f]{32}',uid),'stage identity')
    return 'measurement-'+uid

def measured(base,cid):
    root=target(base,cid)
    need(root.name==cid,'private cgroupfs only')
    marker=base/'out'/(cid+'.scope')
    info=marker.lstat()
    need(info.st_uid==0 and info.st_mode==0o100400 and info.st_nlink==1,'stage file')
    return root.parent/stage_name(marker.read_text())/cid

def bind(base,cid,uid):
    import os
    target(base,cid)
    stage_name(uid)
    fd=os.open(base/'out'/(cid+'.scope'),os.O_WRONLY|os.O_CREAT|os.O_EXCL|os.O_NOFOLLOW,0o400)
    with os.fdopen(fd,'w') as stream:stream.write(uid)
    return measured(base,cid)
