"""Synthetic private daemon only. Save the reader state even on failed teardown."""
import os,sys,tempfile,json
from pathlib import Path
from snapshot import need
from teardown_trial import prepare,bind

def persist(out,stage,record):
    with (out/('late-'+stage+'.json')).open('x') as f:
        json.dump(record,f,sort_keys=True)

def arm(stack,out,row,leaf):
    need(os.getuid()==0 and sys.argv[3:]==['--closed-nine'] and
         os.environ['GITHUB_RUN_ATTEMPT']=='1' and row['synthetic'] is True and
         row['production'] is False and leaf.name==row['id'],'closed fixture scope')
    root=Path(stack.enter_context(tempfile.TemporaryDirectory(prefix='s2-reader-',dir='/var/tmp')))
    info=dict(scope='synthetic-only',production_eligible=False,page=os.sysconf('SC_PAGE_SIZE'),
              group=row['start']['group'],container=row['id'],execution=row['execution_id'],
              commit=row['commit'],run=row['run_id'],attempt=row['attempt'],stage=row['stage'])
    stack.callback(persist,out,row['stage'],info)
    prepare(info,root)
    inode=info['group'][1]
    proc=bind(info,root,stack,leaf,inode)
    need(proc.poll() is None and leaf.stat().st_ino==inode and
         (leaf/'cgroup.procs').read_text()==str(row['pid'])+'\n','observer membership')
    return proc
