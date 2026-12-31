"""Trusted synthetic BOOT exercises. No real targets or production permit."""
import json,os,platform,re,subprocess as sp,tempfile,time,uuid
from contextlib import ExitStack
from hashlib import sha256
from pathlib import Path
from admission26 import BOOT
from scope26 import hierarchy
from teardown_trial import prepare,bind,point,docker,need
from runtime26 import fingerprint
import sys
sys.path.insert(0,str(Path(__file__).resolve().parent / "predelete"))
from cold_schedule import CONFIG
from lifetime import bracket
from parent_watch import review_recorded,fields

def verify(row):
    need(type(row['expected']) is int and row['expected'] in (0,137) and
         row['exit']==row['expected']==row['attached'] and row['oom'] is False,'exit')
    need(row['removed'] is True and row['absent'] is True and row['reader_exit']==0,'cleanup')
    need(row['start_ns']<row['bound_ns']<row['released_ns']<row['clean_ns']<=row['joined_ns'],'time')
    a,b=row['reader'].splitlines()
    need(a==row['binding'] and re.fullmatch('BOUND [1-9][0-9]*',a)
         and re.fullmatch('FINAL( [0-9]+){25}',b),'transcript')
    v=list(map(int,b.split()[1:]))
    need(all(n<2**64 for n in v) and a==f'BOUND {v[0]}' and v[1:6]==[1,1,0,0,0]
         and v[10:12]==[0,1] and v[13:15]==[0,0],'event identity')
    need(row['released_ns']<v[18]<=row['joined_ns'] and v[19]==row['inode'] and not any(v[20:]),'release')
    need(row['released_ns']<v[16]<=row['joined_ns'] and
         0<int(row['before']['memory.peak'])<=v[12]*row['page'] and v[15]<=v[12],'offline')
    need(v[6]==1 and v[12]<=v[7] and v[8:10]==[0,0] and v[16]<=v[17]<=row['joined_ns'],'free')

def verify_anchor(row):
    review_recorded(row)
    need(row['anchor_removed'] is True and row['anchor']!=row['id']
         and row['membership']=='0::/'+row['parent']+'/docker-'+row['id']+'.scope','anchor binding')
    need(row['parent_delta']==dict(oom=0,oom_kill=0,max=0),'parent pressure')
    need(row['anchor_ready']['inode']==row['anchor_before']['inode']!=row['inode'],'anchor identity')
    need(row['limits']=={'cpu.max':'200000 100000','memory.max':'4294967296',
                          'memory.swap.max':'0','pids.max':'128'},'quota')
    need(row['before']['pids.max']=='128\n' and row['before']['pids.current']=='1\n'
         and row['before']['memory.max']=='4294967296\n' and row['page']==4096,'live limits')
    counts=fields(row['before']['memory.events'])
    need(counts['oom']==counts['oom_kill']==counts['max']==0 and
         row['before']['pids.events']==row['before']['pids.events.local']=='max 0\n','early pressure')

def run(row,root,stack,image,parent):
    prepare(row,root)
    token='s2-boot-'+uuid.uuid4().hex
    mount=row['mount']=hierarchy()
    row['page']=os.sysconf('SC_PAGE_SIZE')
    row['start_ns']=time.monotonic_ns()
    cid=attach=None
    try:
        argv=['/usr/local/bin/python','-I','-S','-B','-c',BOOT,
              '/usr/local/bin/python','-I','-S','-B','-c','raise SystemExit(%d)'%row['expected']]
        cid=row['id']=docker('create','-i','--cgroup-parent='+parent,'--platform=linux/amd64','--name',token,
            '--network=none','--read-only','--cap-drop=ALL','--user=65534:65534',
            '--security-opt=no-new-privileges','--ipc=none','--pids-limit=128','--cpus=2',
            '--memory=4g','--memory-swap=4g',image,*argv)
        attach=sp.Popen(['docker','start','-ai',cid],stdin=sp.PIPE,stdout=sp.PIPE,stderr=sp.PIPE)
        for _ in range(80):
            info=json.loads(docker('inspect',cid))[0]
            if info['State']['Running']:break
            need(attach.poll() is None,'attach')
            time.sleep(.05)
        else:raise TimeoutError('startup')
        cfg=info['Config']
        host=info['HostConfig']
        need(info['Id']==cid and info['Image']==CONFIG['3.11'] and not info['Mounts']
             and cfg['Cmd']==argv and cfg['User']=='65534:65534' and not host['Privileged']
             and host['NetworkMode']==host['IpcMode']=='none' and host['ReadonlyRootfs']
             and host['CapDrop']==['ALL'] and not host['CapAdd'] and
             'no-new-privileges' in host['SecurityOpt'],'isolation')
        pid=row['pid']=info['State']['Pid']
        membership=Path(f'/proc/{pid}/cgroup')
        path=row['membership']=membership.read_text().strip()
        need(path=='0::/'+parent+'/docker-'+cid+'.scope','membership')
        leaf=Path('/sys/fs/cgroup')/path[4:]
        inode=row['inode']=leaf.stat().st_ino
        limits=row['limits']={k:(leaf/k).read_text().strip() for k in
                              ('cpu.max','memory.max','memory.swap.max','pids.max')}
        need(list(limits.values())==['200000 100000','4294967296','0','128'],'limits')
        proc=bind(row,root,stack,leaf,inode)
        row['before']=point(leaf,inode,pid)
        need(membership.read_text().strip()==path and hierarchy()==mount and
             row['before']['pids.events']=='max 0\n' and proc.poll() is None and
             attach.poll() is None,'release')
        row['released_ns']=time.monotonic_ns()
        stdout,stderr=attach.communicate(input=b'G',timeout=180)
        row['attached']=attach.returncode
        state=json.loads(docker('inspect',cid))[0]['State']
        row.update(exit=state['ExitCode'],oom=state['OOMKilled'],stdout=stdout.decode(),stderr=stderr.decode())
        need(not stdout and not stderr and state['Status']=='exited' and not state['Error']
             and state['Pid']==0 and not row['oom'] and row['attached']==row['exit']==row['expected'],'state')
    finally:
        ids=docker('ps','-aq','--no-trunc','--filter','name=^/'+token+'$')
        if ids:
            need(ids==cid,'cleanup identity')
            docker('rm','-f',cid)
        if attach is not None:attach.wait(timeout=5)
        row['removed']=not docker('ps','-aq','--filter','name=^/'+token+'$')
    try:leaf.stat()
    except FileNotFoundError:row['absent']=True
    need(row['removed'] and row.get('absent') and hierarchy()==mount,'residual')
    row['clean_ns']=time.monotonic_ns()

if __name__=='__main__':
    need(os.getuid()!=0 and os.environ['GITHUB_RUN_ATTEMPT']=='1' and platform.machine()=='x86_64','scope')
    image=json.loads(Path('audit25/images.json').read_bytes())['3.11']
    out=dict(commit=os.environ['GITHUB_SHA'],run=os.environ['GITHUB_RUN_ID'],attempt=1,
             kernel=platform.release(),scope='synthetic-only',terminal='INCONCLUSIVE',
             production_eligible=False,cases=[],image=image,resource_config=fingerprint,
             boot_sha256=sha256(BOOT.encode()).hexdigest())
    try:
        docker('pull','--platform=linux/amd64',image)
        with ExitStack() as stack:
            for expected in (0,137):
                row=dict(expected=expected,image=image,execution_id=uuid.uuid4().hex,run_id=out['run'])
                out['cases'].append(row)
                root=Path(stack.enter_context(tempfile.TemporaryDirectory()))
                with bracket(image,row) as parent:
                    anchor=Path('/sys/fs/cgroup')/parent/('docker-'+row['anchor']+'.scope')
                    row['anchor_stat']=(anchor/'memory.stat').read_text()
                    run(row,root,stack,image,parent)
                verify_anchor(row)
        a,b=out['cases']
        need(a['clean_ns']<b['start_ns'] and all(a[k]!=b[k] for k in ('binding','id','inode')),'separation')
        for row in out['cases']:
            try:verify(row)
            except RuntimeError as exc:row['error']=str(exc)
            else:row['verified']=True
        need(all(row.get('verified') for row in out['cases']),'incomplete callbacks')
    finally:
        with open('trial.json','x') as f:json.dump(out,f,indent=2)
