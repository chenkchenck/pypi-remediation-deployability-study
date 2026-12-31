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
    return proc
