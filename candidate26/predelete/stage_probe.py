"""Synthetic private daemon only. Save the reader state even on failed teardown."""
import os,sys,tempfile,json
from pathlib import Path
from snapshot import need
from teardown_trial import prepare,bind

def persist(out,stage,record):
    with (out/('late-'+stage+'.json')).open('x') as f:
        json.dump(record,f,sort_keys=True)

def materialize(cache,root,info):
    from hashlib import sha256
    data,header,reader=cache
    meta=json.loads(data)
    need(sha256(header).hexdigest()==meta['abi']['header_sha256'] and
         sha256(reader).hexdigest()==meta['reader_sha256'],'observer cache drift')
    for name,raw in [('reader',reader),('types.h',header)]:
        with (root/name).open('xb') as f:f.write(raw)
    (root/'reader').chmod(0o500)
    info.update(abi=meta['abi'],reader_sha256=meta['reader_sha256'])

def arm(stack,out,row,leaf):
    cold=sys.argv[3:]==['--cold-nine'] and os.environ.get('S2_COLD_LATE')=='1'
    need(os.getuid()==0 and (sys.argv[3:] in (['--closed-nine'],['--closed-deadline'],['--closed-pressure']) or cold) and
         os.environ['GITHUB_RUN_ATTEMPT']=='1' and row['synthetic'] is True and
         row['production'] is False and leaf.name==row['id'],'closed fixture scope')
    root=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='s2-reader-',dir='/var/tmp')))
    info=dict(scope='synthetic-only',production_eligible=False,page=os.sysconf('SC_PAGE_SIZE'),
              group=row['start']['group'],container=row['id'],execution=row['execution_id'],
              commit=row['commit'],run=row['run_id'],attempt=row['attempt'],stage=row['stage'])
    if cold:info['cell_start_ns']=stack.cold_start_ns
    stack.callback(persist,out,row['stage'],info)
    # Only reuse host ABI and reader in this cell. Each leaf still gets its own
    # compiled ID, fresh object, map, links, serial and independent terminal log.
    if not hasattr(stack,'observer_build'):
        prepare(info,root)
        meta=json.dumps(dict(abi=info['abi'],reader_sha256=info['reader_sha256']))
        stack.observer_build=(meta,(root/'types.h').read_bytes(),(root/'reader').read_bytes())
    else:
        materialize(stack.observer_build,root,info)
    inode=info['group'][1]
    proc=bind(info,root,stack,leaf,inode,cell=True,cold=cold)
    need(proc.poll() is None and leaf.stat().st_ino==inode and
         (leaf/'cgroup.procs').read_text()==str(row['pid'])+'\n','observer membership')
    if cold:
        capture_reader(info,proc,root,'before_workload')
        stack.callback(capture_reader,info,proc,root,'after_teardown')
    return proc


def capture_reader(info,proc,root,label):
    """Read only this supervisor's own synthetic reader, never target processes."""
    import time
    from hashlib import sha256
    begin=time.monotonic_ns()
    need(proc.poll() is None,'reader supervisor exited')
    children=Path(f'/proc/{proc.pid}/task/{proc.pid}/children')
    child,=children.read_text().split()
    p=Path('/proc')/child
    def identity():
        fields=(p/'stat').read_text().rsplit(')',1)[1].split()
        need(int(fields[1])==proc.pid and (p/'exe').samefile(root/'reader'),'reader lineage')
        return dict(pid=int(child),birth=int(fields[19]),parent=proc.pid,
                    exe=sha256((p/'exe').read_bytes()).hexdigest())
    first=identity()
    need(first['exe']==info['reader_sha256'],'reader digest')
    opened={}
    for fd in sorted((p/'fd').iterdir()):
        target=os.readlink(fd)
        if 'bpf' not in target:continue
        meta=(p/'fdinfo'/fd.name).read_text()
        need(len(meta)<16384 and os.readlink(fd)==target,'descriptor drift')
        opened[fd.name]=dict(kind=target,info=meta)
    need(first==identity() and proc.poll() is None,'reader changed')
    info[label]=dict(begin=begin,end=time.monotonic_ns(),identity=first,descriptors=opened)


def loaded_programs(info,row):
    """Kernel descriptor observations, not an independent authorization."""
    import re
    a,b=info['before_workload'],info['after_teardown']
    need(info['bound_ns']<=a['begin']<a['end']<row['released']<info['cell_released_ns']
         <=b['begin']<b['end']<=info['signal_ns'],'reader brackets')
    need(a['identity']==b['identity'] and a['identity']['exe']==info['reader_sha256'],'reader continuity')
    def inventory(sample):
        programs={}
        links={}
        for fd,rec in sample['descriptors'].items():
            def field(name):
                hits=re.findall('^'+name+r':\s*(\S+)$',rec['info'],re.M)
                need(len(hits)==1,'kernel field '+name)
                return hits[0]
            if rec['kind']=='anon_inode:bpf-prog':
                pid=int(field('prog_id'))
                tag=field('prog_tag')
                need(pid>0 and pid not in programs and re.fullmatch('[a-f0-9]{16}',tag),'program tag')
                programs[pid]=[fd,tag]
            elif rec['kind']=='anon_inode:bpf_link':
                link=int(field('link_id'))
                need(link>0 and link not in links,'link identity')
                need(field('link_type')=='tracing' and field('attach_type')=='24','tracing link')
                links[link]=[fd,int(field('prog_id')),field('prog_tag'),int(field('target_btf_id'))]
        need(len(programs)==len(links)==4 and {x[1] for x in links.values()}==set(programs),
             'program attachment inventory')
        need(all(programs[pid][1]==tag and target>0 for _,pid,tag,target in links.values())
             and len({x[3] for x in links.values()})==4,'program tag or target')
        from accounting_inventory import OBSERVER_CALLBACKS
        targets=info['abi']['btf']['observer_targets']
        need(set(targets)==set(OBSERVER_CALLBACKS) and all(type(n) is int and n>0 for n in targets.values())
             and {x[3] for x in links.values()}==set(targets.values()),'callback targets')
        return programs,links
    start=inventory(a)
    need(start==inventory(b),'loaded program drift')
    return start
