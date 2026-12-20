"""Host-side lifetime bracket. Only the trusted fixture may supply the image."""
from contextlib import contextmanager
from anchor_ready import PROGRAM, wait_ready, observe
from terminal import snap,counter,cmd,uuid,Path,json,time
@contextmanager
def bracket(image,r):
    parent='study'+uuid.uuid4().hex+'.slice'
    root=Path('/sys/fs/cgroup')/parent
    if root.exists():raise RuntimeError('parent exists')
    a=cmd('docker','run','-d','--cgroup-parent='+parent,'--network=none','--read-only','--ipc=none',
        '--user=65534:65534','--cap-drop=ALL','--security-opt=no-new-privileges','--memory=64m',
        '--memory-swap=64m','--pids-limit=8','--cpus=0.1',image,'python','-I','-S','-B','-c',PROGRAM)
    try:
        leaf=root/('docker-'+a+'.scope')
        r.update(anchor=a,parent=parent)
        wait_ready(leaf,r)
        first=r['anchor_before']=snap(leaf)
        pre=r['parent_start']=snap(root)
        if pre['children']!=['docker-'+a+'.scope']:raise RuntimeError('parent membership')
        from parent_watch import observe_parent, settle
        with observe_parent(root,r) as read_parent:
            try:yield parent
            finally:
                for _ in range(30):
                    post=r['parent_end']=snap(root)
                    if post['children']==pre['children']:break
                    time.sleep(.1)
                if pre['inode']!=post['inode'] or pre['children']!=post['children'] or not r.get('removed'):
                    raise RuntimeError('uncertain teardown')
                observe(leaf,r,'anchor_final')
                r['parent_watch']['after']=read_parent()
                settle(r, read_parent)
                last=r['anchor_after']=snap(leaf)
                if first['inode']!=last['inode'] or first['children'] or last['children']:
                    raise RuntimeError('anchor identity')
                for k,e in [('memory.events','oom_kill'),('memory.events','oom'),('pids.events','max')]:
                    if counter(last,k,e)!=counter(first,k,e):
                        raise RuntimeError('anchor resource event')
                events={e:counter(post,k,e)-counter(pre,k,e) for k,e in [('memory.events','oom_kill'),('memory.events','oom'),('pids.events','max')]}
                if min(events.values())<0:raise RuntimeError('counter reset')
                r['parent_delta']=events
    finally:
        cmd('docker','rm','-f',a)
        if cmd('docker','ps','-aq','--filter','id='+a):raise RuntimeError('anchor residual')
        r['anchor_removed']=True
