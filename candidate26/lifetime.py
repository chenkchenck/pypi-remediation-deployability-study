"""Host-side lifetime bracket. Only the trusted fixture may supply the image."""
from contextlib import contextmanager
from terminal import snap,counter,cmd,uuid,Path,json,time
@contextmanager
def bracket(image,r):
    parent='study'+uuid.uuid4().hex+'.slice'
    root=Path('/sys/fs/cgroup')/parent
    if root.exists():raise RuntimeError('parent exists')
    a=cmd('docker','run','-d','--cgroup-parent='+parent,'--network=none','--read-only','--ipc=none',
        '--user=65534:65534','--cap-drop=ALL','--security-opt=no-new-privileges','--memory=64m',
        '--memory-swap=64m','--pids-limit=8','--cpus=0.1',image,'python','-B','-c','import time;time.sleep(240)')
    try:
        pre=r['parent_start']=snap(root)
        if pre['children']!=['docker-'+a+'.scope']:raise RuntimeError('parent membership')
        r['anchor']=a
        r['parent']=parent
        try:yield parent
        finally:
            for _ in range(30):
                post=r['parent_end']=snap(root)
                if post['children']==pre['children']:break
                time.sleep(.1)
            if pre['inode']!=post['inode'] or pre['children']!=post['children'] or not r.get('removed'):
                raise RuntimeError('uncertain teardown')
            if cmd('docker','inspect','-f','{{.State.Running}}',a)!='true':raise RuntimeError('anchor lost')
            events={e:counter(post,k,e)-counter(pre,k,e) for k,e in [('memory.events','oom_kill'),('memory.events','oom'),('pids.events','max')]}
            if min(events.values())<0:raise RuntimeError('counter reset')
            r['parent_delta']=events
    finally:
        cmd('docker','rm','-f',a)
        if cmd('docker','ps','-aq','--filter','id='+a):raise RuntimeError('anchor residual')
        r['anchor_removed']=True
