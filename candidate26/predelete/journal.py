"""Diagnostic only. Host-owned directory, no container-supplied paths."""
import os, json, hashlib, time, stat, re
from pathlib import Path
from snapshot import sample, need

def digest(path):
    h=hashlib.sha256()
    with open(path,'rb') as f:
        for block in iter(lambda:f.read(131072),b''):h.update(block)
    return h.hexdigest()

from lineage import parent_of

def caller(cid):return parent_of(os.getpid(),cid)

def status(root):
    fd=os.open(root.parent,os.O_DIRECTORY|os.O_NOFOLLOW)
    try:
        st=os.fstat(fd)
        try:
            leaf=os.stat(root.name,dir_fd=fd,follow_symlinks=False)
            need(stat.S_ISDIR(leaf.st_mode),'leaf type')
            group=[leaf.st_dev,leaf.st_ino]
        except FileNotFoundError:group=None
        return [[st.st_dev,st.st_ino],group]
    finally:os.close(fd)

def persist(path,obj):
    with path.open('x') as f:
        json.dump(obj,f)
        f.flush()
        os.fsync(f.fileno())
    fd=os.open(path.parent,os.O_DIRECTORY)
    try:os.fsync(fd)
    finally:os.close(fd)

def record(base,root,args,binary,delegate,entered):
    cid=args[-1]
    directory=base/'out'/cid
    row=dict(id=cid,entered=entered,args=args)
    try:
        need(root.name in (cid,'docker-'+cid+'.scope'),'callback target')
        need((base/'expected').read_text()==cid,'wrong id')
        directory.mkdir(mode=0o700,exist_ok=True)
        for slot in range(1,33):
            path=directory/str(slot)
            try:path.mkdir(mode=0o700)
            except FileExistsError:continue
            break
        else:raise ValueError('callback overflow')
        row.update(slot=slot,before=status(root))
        if slot==1:sample(root,row.setdefault('snapshot',{}))
        row.update(caller=caller(cid),runtime=digest(binary))
        if slot==2 and args[-3:-1]==['delete','--force']:
            try:
                from ancestry import capture
                row['origin']=capture(cid)
            except Exception as exc:
                row['origin_error']=repr(exc)  # never suppress cleanup or infer origin
    except Exception as exc:
        row.update(error=repr(exc),errno=getattr(exc,'errno',None))
    try:persist(path/'entry',row)
    except Exception as exc:
        # Even if the evidence volume fails, attempt the required cleanup.
        try:persist(base/('lost-'+cid+'-'+str(entered)),dict(error=repr(exc)))
        except Exception:pass
    begin=time.monotonic_ns()
    rc=delegate()
    done=dict(begin=begin,end=time.monotonic_ns(),rc=rc)
    try:
        done['after']=status(root)
        done['checked']=time.monotonic_ns()
        persist(path/'result',done)
    except Exception:pass # absent result rejects the journal
    return rc

def replay(out,cid,group,released,checked,pins):
    need(re.fullmatch('[0-9a-f]{64}',cid) and not list(out.parent.glob('lost-*')),'journal loss')
    directory=out/cid
    names={p.name for p in directory.iterdir()}
    need(names in ({'1'},{'1','2'}),'callback count')
    need(all(re.fullmatch("[0-9a-f]{64}",pins[k]) for k in ("runtime","sha")) and pins["exe"].startswith("/"),"pin format")
    receipts={}
    previous=released
    for slot in range(1,len(names)+1):
        path=directory/str(slot)
        need({p.name for p in path.iterdir()}=={'entry','result'},'incomplete')
        raw=[(path/name).read_bytes() for name in ('entry','result')]
        receipts[str(slot)]=[hashlib.sha256(data).hexdigest() for data in raw]
        a,b=map(json.loads,raw)
        need('error' not in a and a['slot']==slot and a['id']==cid,'identity')
        need(previous<a['entered']<b['begin']<b['end']<=b['checked']<checked,'overlap')
        previous=b['checked']
        need(type(b['rc']) is int and b['rc']==0,'delegate failed')
        need(a['runtime']==pins['runtime'] and a['caller']['exe']==pins['exe']
             and a['caller']['sha']==pins['sha'],'host pin')
        original=pins['parent']
        need(original['cid']==cid,'parent mismatch')
        if slot==2 and 'peer' in pins and a['caller']!=original:
            from ancestry import correlate
            other=a['caller']
            need(other['inode']==original['inode'] and other['pid']!=original['pid']
                 and other['start']>=original['start'] and 'origin_error' not in a,'cleanup process')
            correlate(pins['peer'],a,b,dict(cid=cid,exe=pins['exe'],sha=pins['sha'],
                      boot=original['boot'],runtime=pins['runtime'],parent=parent,
                      prefix=pins['prefix'],argv_sha=pins['cleanup_sha']))
        else:need(a['caller']==original,'parent mismatch')
        if 'prefix' in pins:
            need(a['args'] in [pins['prefix']+suffix+[cid] for suffix in
                               (['delete'],['delete','--force'],['delete','-f'])],'invocation')
        else:
            need(a['args']==pins['args'][slot-1]+[cid],'invocation')
        if slot==1:
            first=a
            parent=a['before'][0]
            need(a['before']==[parent,group] and a['snapshot']['group']==group and
                 a['entered']<a['snapshot']['begin']<a['snapshot']['end']<b['begin'],'leaf')
        else:
            need(a['before']==[parent,None] and 'snapshot' not in a and
                 a['args'][-3:-1] in (['delete','--force'],['delete','-f']),'repeat')
        need(b['after']==[parent,None],'deletion not confirmed')
    audit=dict(callbacks=len(names),terminal='INCONCLUSIVE',production_eligible=False)
    if 'peer' in pins:audit['callback_sha256']=receipts
    return first,audit
