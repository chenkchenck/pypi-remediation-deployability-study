"""Synthetic private runtime only. Reuse the cell provisioning and audit contracts."""
import uuid,json,os,re,time,stat
from contextlib import contextmanager
from pathlib import Path
from snapshot import need
from cell26 import scratch
from runtime26 import policy,space,fingerprint
from scope26 import runtime_contract
from mount_audit import INSPECT,validate
from volume_guard import loop_device

DEST={'tmp':'/tmp','site':'/mnt/site','report':'/mnt/stage2_report'}

def bindings(root,readonly=False,network="none"):
    return [str(root/k)+':'+dest+(':ro' if k=='site' and readonly else ':rw') for k,dest in DEST.items()]+[
        str(root/k)+':'+dest+':ro' for k,dest in CACHES.items() if network=="none" or k=="cache"]

def check_mounts(info,root,readonly=False,network="none"):
    need(sorted(info['HostConfig']['Binds'])==sorted(bindings(root,readonly,network)),'bind list')
    from transfer_mounts import target_admission
    target_admission(root,info)
    runtime_contract(info,root,stage='import_smoke_test' if readonly else 'synthetic_disk',
                     network=network,caches={dest:root/k for k,dest in CACHES.items() if network=="none" or k=="cache"})

def check_paths(root,loop,*,seeded=False,installed=False,extras=()):
    need(loop_device(root,root.parent/'disk')==loop,'volume changed')
    device=root.stat().st_dev
    ids={}
    for name in DEST.keys() | CACHES.keys():
        s=(root/name).lstat()
        need(stat.S_ISDIR(s.st_mode) and s.st_dev==device and s.st_uid==s.st_gid==(0 if name in CACHES else 65534)
             and not s.st_mode&0o022,'volume ownership')
        if name not in extras and not ((seeded and name in CACHES) or (installed and name=='site')):
            need(not any((root/name).iterdir()),'scratch residue')
        ids[name]=[s.st_dev,s.st_ino]
    need(len({v[1] for v in ids.values()})==len(ids),'directory alias')
    return ids

def point(root,volume):
    from offline_plan import verify_inputs
    inputs=verify_inputs(root,volume.get('inputs',{}))
    extras=[]
    if 'cold_outputs' in volume:
        from cold_outputs import verify
        need('report_sha' not in volume and 'downloads' not in volume,'mixed output modes')
        verify(root,volume)
        extras.append('report')
    if 'report_sha' in volume:
        from offline_plan import read
        from dependency_chain import sha
        need({p.name:sha(read(p)) for p in (root/'report').iterdir()}=={'pip_report.json':volume['report_sha']},'report drift')
        extras.append('report')
    if 'downloads' in volume:
        folder=root/'tmp/deps'
        need(not folder.is_symlink() and list((root/'tmp').iterdir())==[folder] and
             {p.name:sha(read(p)) for p in folder.iterdir()}==volume['downloads'],'downloads changed')
        extras.append('tmp')
    ids=check_paths(root,volume['loop'],extras=extras,seeded=bool(inputs),installed='installed' in volume)
    need(ids==volume['directories'],'directory replaced')
    host=space(root.parent)
    need(host[0]>=policy['host_reserve'],'disk reserve')
    return dict(inputs=inputs,at=time.monotonic_ns(),paths=ids,free=space(root),host=host)

def namespace(cmd,cid,root,volume,row,readonly=False,network="none"):
    snapshot=json.loads(cmd('exec','--user=65534:65534',cid,'/usr/local/bin/python','-I','-S','-B','-c',INSPECT))
    row['namespace']=snapshot
    validate(snapshot,'import_smoke_test' if readonly else 'synthetic_disk')
    mounts={line.split()[4]:line.split() for line in snapshot['lines']}
    for name,dest in (DEST|CACHES).items():
        if network!='none' and name=='offline_cache':
            need(dest not in mounts,'online cache exposure')
            continue
        row=mounts[dest]
        if name in CACHES:
            need('ro' in row[5].split(',') and snapshot['writable'][dest] is False,'cache writable')
        need(row[2]==volume['loop'] and row[3]=='/'+name and 'noexec' not in row[5].split(','),'namespace device')
    return snapshot

@contextmanager
def allocate(out,disk,image,save,plan=None):
    need(re.fullmatch('[a-f0-9]{40}',os.environ['GITHUB_SHA']) and os.environ['GITHUB_RUN_ID'].isdigit()
         and os.environ['GITHUB_RUN_ATTEMPT']=='1' and os.environ['GITHUB_JOB']=='trial','run')
    need(not policy['production_enabled'] and os.getuid()==0 and Path(os.environ['RUNNER_TEMP'])==out,'fixture')
    key=['synthetic-private',image,'linux/amd64']
    volume=dict(execution_id=uuid.uuid4().hex,synthetic=True,production_eligible=False,key=key,fingerprint=fingerprint,records=[])
    try:
        with scratch(volume) as root:
            need(root.parent.parent==disk,'scratch destination')
            for k in CACHES:
                (root/k).mkdir(mode=0o755)
            volume['directories']=check_paths(root,volume['loop'])
            if plan is not None:
                from offline_plan import provision
                volume['inputs']=provision(root,plan)
            volume['before']=point(root,volume)
            yield root,volume
            volume['after']=point(root,volume)
    finally:
        save('volume',volume)

def journal(out,volume):
    guard=volume['volume_guard']
    folder=out/'stage2-volumes'
    need(guard['status']=='released' and volume['cleanup'] is True and volume['detached'] is True,'volume not released')
    key=guard['binding']['id']
    need({p.name for p in folder.iterdir()}=={key+'.start.json',key+'.end.json'},'volume journal')
    import hashlib
    for suffix in ('start','end'):
        raw=(folder/(key+'.'+suffix+'.json')).read_bytes()
        need(hashlib.sha256(raw).hexdigest()==guard[suffix+'_sha256'],'journal hash')
        record=json.loads(raw)
        need(record['binding']==guard['binding'],'volume binding')
    need(record['decision']=='clean' and record['start_sha256']==guard['start_sha256'],'volume decision')

OFFLINE=['PIP_DISABLE_PIP_VERSION_CHECK=1','PIP_NO_INDEX=1','PIP_FIND_LINKS=/mnt/offline_cache']
CACHES={'cache':'/mnt/cache','offline_cache':'/mnt/offline_cache'}

def launch(image,script):
    from admission26 import wrap
    inner=script if isinstance(script,list) else ['/usr/local/bin/python','-I','-S','-B','-c',script]
    return wrap([image,*inner],
                dict(image=image,synthetic=True))

def attest(info,image,script):
    from admission26 import BOOT
    path='/usr/local/bin/python'
    flags=['-I','-S','-B','-c']
    inner=script if isinstance(script,list) else [path]+flags+[script]
    need(info['Config']['Image']==image and info['Path']==path
         and info['Args']==flags+[BOOT]+inner,'bootstrap command')
    return [path,*info['Args']]


def reserve(volume,name,image,*,schedule=None,script=None):
    cell=volume['execution_id']
    need(re.fullmatch('[0-9a-f]{32}',cell) and volume['volume_guard']['binding']['execution']==cell,'cell identity')
    need(volume['key']==['synthetic-private',image,'linux/amd64'] and volume['fingerprint']==fingerprint,'configuration')
    version=os.environ['FIXTURE_PYTHON']
    need(version in ('3.11','3.12','3.13'),'version')
    need(('cold_schedule_sha256' in volume)==(schedule is not None),'schedule required')
    uid=uuid.uuid4().hex if schedule is None else schedule.take(volume,image,name,script)
    need(uid!=cell and all(rec['execution_id']!=uid and rec['stage']!=name and rec['removed'] is True
                           for rec in volume['records']),'stage reuse')
    row=dict(stage=name,execution_id=uid,joined_cell=cell,target_id='synthetic-'+cell,
             synthetic=True,production=False,image=image,python_version=version,
             run_id=os.environ['GITHUB_RUN_ID'],attempt=os.environ['GITHUB_RUN_ATTEMPT'],
             commit=os.environ['GITHUB_SHA'],resource_sha256=fingerprint)
    receipt=dict(stage=name,execution_id=uid,removed=False,container='unconfirmed')
    volume['records'].append(receipt)
    return row,receipt


def wait_attached(attach,row,cmd,seconds):
    import base64,subprocess
    try:
        return attach.communicate(timeout=seconds)
    except subprocess.TimeoutExpired as exc:
        cid=row['id']
        row['timeout']=True
        evidence=row['deadline']=dict(seconds=seconds,observed_ns=time.monotonic_ns(),
            partial_out=base64.b64encode(exc.output or b'').decode(),
            partial_err=base64.b64encode(exc.stderr or b'').decode())
        try:
            info,=json.loads(cmd('inspect',cid))
            need(info['Id']==cid,'timeout container mismatch')
            state=evidence['before']=info['State']
            if state['Running'] is True:
                need(state['Pid']==row['pid']>1,'timeout PID mismatch')
                stop=row['forced_signal']=dict(container=cid,signal='KILL',begin=time.monotonic_ns())
                stop['ack']=cmd('kill','--signal=KILL',cid)
                stop['end']=time.monotonic_ns()
                need(stop['ack']==cid,'timeout acknowledgement')
            # communicate after TimeoutExpired includes the bytes already read.
            out,err=attach.communicate(timeout=8)
            evidence['drained_ns']=time.monotonic_ns()
            row.update(stdout_b64=base64.b64encode(out).decode(),stderr_b64=base64.b64encode(err).decode())
            need(out.startswith(exc.output or b'') and err.startswith(exc.stderr or b''),'timeout output loss')
            return out,err
        except BaseException as problem:
            row['monitor_error']='timeout collection: '+type(problem).__name__
            raise


def abort_space(root,volume,row):
    # Diagnostic only. Never replace point(), walk interrupted target files,
    # or let a failed sample suppress cgroup cleanup.
    data=row['abort_space']=dict(at=time.monotonic_ns(),production_eligible=False,status='incomplete')
    try:
        device=root.stat().st_dev
        data['device']=f'{os.major(device)}:{os.minor(device)}'
        need(data['device']==volume['loop'],'abort mount drift')
        data['free']=space(root)
        data['host']=space(root.parent)
        need(root.stat().st_dev==device,'abort mount changed')
        data['status']='observed'
    except (OSError,ValueError) as exc:
        data['error']=str(exc)
