"""One private ext4 volume per cell. Only synthetic entry is enabled."""
import base64,hashlib,shutil,contextlib,json,os,subprocess as sp,tempfile,time,uuid
from pathlib import Path
from runtime26 import policy,fingerprint,base,observe,cmd,remove,admission,space

def require_removed(cell):
    # Never unlink a cold volume when a daemon could still hold one of its binds.
    if ('pending_peer' in cell or any(peer.get('status')!='removed' for peer in cell.get('owned_peers',()))
            or ('private_network' in cell and cell['private_network'].get('removed') is not True)):
        cell.update(cleanup=False,quarantine_reason='unconfirmed cold teardown')
        raise RuntimeError('quarantine')
    # A replay has child records; checking only the container on the outer
    # cell previously allowed unconfirmed child teardown to discard the disk.
    for row in [cell, *cell.get('records',[])]:
        if (('proxy_id' in row and row.get('proxy_removed') is not True) or
                ('container' in row and row.get('removed') is not True) or
                (('anchor' in row or 'parent' in row) and row.get('anchor_removed') is not True)):
            cell['cleanup']=False
            cell['quarantine_reason']='unconfirmed child teardown'
            raise RuntimeError('quarantine')


def capture_logs(cid,record):
    logs=sp.run(['docker','logs',cid],capture_output=True,timeout=15,check=True)
    for key in ('stdout','stderr'):
        raw=getattr(logs,key)
        record[key+'_b64']=base64.b64encode(raw).decode('ascii')
        record[key+'_sha256']=hashlib.sha256(raw).hexdigest()
        try:
            record[key]=raw.decode('utf-8')
        except UnicodeDecodeError:
            record.setdefault('log_encoding_error',[]).append(key)
            record['measurement_tool_error']=True
            record[key]=raw.decode('utf-8',errors='backslashreplace')


@contextlib.contextmanager
def scratch(r):
    from volume_guard import claim
    with claim(r), allocated(r) as root:
        yield root


@contextlib.contextmanager
def allocated(r):
    from scope_binding import host_preflight
    host_preflight(r)
    from volume_guard import loop_device, detached
    parent=Path(tempfile.mkdtemp())
    root=parent/'fs'
    disk=parent/'disk'
    r.update(cleanup=False,quarantine=str(parent))
    try:
        root.mkdir()
        if space(parent)[0]<policy['nominal_bytes']+policy['host_reserve']:
            raise ValueError('host reserve')
        cmd('fallocate','-l',str(policy['nominal_bytes']),disk)
        cmd('mkfs.ext4','-F','-q','-m','0','-N',str(policy['nominal_inodes']),disk)
        r['mount_requested']=True
        cmd('sudo','mount','-o','loop,nosuid,nodev,exec',disk,root)
        r['loop']=loop_device(root,disk)
        r['admission']=admission(root,disk)
        for d in ('tmp','site','report'):
            cmd('sudo','install','-d','-m','755' if d=='report' else '700','-o','65534','-g','65534',root/d)
        r['admission']=admission(root,disk)
        yield root
    finally:
        if os.path.ismount(root):cmd('sudo','umount',root)
        require_removed(r)
        if os.path.ismount(root):raise RuntimeError('mount still active')
        if r.get('mount_requested'):
            if 'loop' not in r:
                raise RuntimeError('unknown loop, quarantine')
            r['detached']=detached(r['loop'])
        disk.unlink(missing_ok=True)
        root.rmdir()
        parent.rmdir()
        r.update(cleanup=True,host_recovered=space(parent.parent))

def execute(root,r,args,network='none',*,lifetime_image=None):
    if lifetime_image is None:return _execute(root,r,args,network,None)
    from lifetime import bracket
    images=json.loads((base.parent/'audit25/images.json').read_bytes())
    if lifetime_image!=images[r['python_version']] or lifetime_image not in args:raise ValueError('image binding')
    clock=r['host_intervals']={'begin':time.monotonic()}
    try:
        with bracket(lifetime_image,r) as parent:
            clock['ready']=time.monotonic()
            try:
                return _execute(root,r,args,network,parent)
            finally:
                clock['client_end']=time.monotonic()
    finally:
        clock['end']=time.monotonic()

def retain_exit(cid,r):
    info=json.loads(cmd('docker','inspect',cid))[0]
    if info['Id']!=cid or info['Config']['Image']!=r['image']:
        raise RuntimeError('terminal identity mismatch')
    state=r['state']=info['State']
    r['image_id']=info['Image']
    r['mounts']=info['Mounts']
    from docker_exit import verified
    if not verified(state):
        raise RuntimeError('no confirmed exit')
    capture_logs(cid,r)
    r['monitor_status']='confirmed_exit_incomplete_sampling'

def _execute(root,r,args,network,parent):
    if 'cold_manifest' in r:
        from cold_sidecar import client_command,network_name
        if network!=network_name(r) or args!=client_command(r):
            raise ValueError('cold launch')
    if network!='none':
        info=json.loads(cmd('docker','network','inspect',network))[0]
        if not info['Internal'] or info['Driver']!='bridge' or not network.startswith('fixture26-'):
            raise ValueError('network boundary')
    # args come from the trusted command builder, never from the package.
    mounts=['--volume='+str(root/d)+':'+dest+(':ro' if d=='site' and r['stage']=='import_smoke_test' else ':rw') for d,dest in
            [('tmp','/tmp'),('site','/mnt/site'),('report','/mnt/stage2_report')]]
    if 'cold_manifest' in r:
        from cold_target import verify_input
        source=str(verify_input(root))
        r['cache_sources']={'/mnt/cache':source}
        mounts.append('--volume='+source+':/mnt/cache:ro')
    handshake = r.get('admission_probe') is True
    if handshake:
        from admission26 import wrap
        if network != 'none':
            from proxy_contract import network_name
            modes = [r.get(k) is True for k in ('isolated_tls_fixture','onefile_probe')]
            modes.append('cold_manifest' in r)
            if sum(modes) != 1 or network != network_name(r):
                raise ValueError('unbound network')
        if not parent:
            raise ValueError('fixture boundary')
        args = wrap(args, r)
    cid=cmd('docker','create',*(['--cgroup-parent='+parent] if parent else []),'--platform=linux/amd64','--read-only','--ipc=none',
        '--network='+network,*(['--dns=127.0.0.1'] if network!='none' else []),'--cap-drop=ALL','--security-opt=no-new-privileges',
        '--user=65534:65534','--memory='+str(policy['memory']),'--memory-swap='+str(policy['memory']),
        '--pids-limit='+str(policy['pids']),'--cpus='+str(policy['cpus']),
        '--env=HOME=/tmp','--env=TMPDIR=/tmp','--workdir=/tmp',*mounts,*args)
    r.update(container=cid,removed=False)
    try:
        if parent:
            info=json.loads(cmd('docker','inspect',cid))[0]
            if info['Id']!=cid or info['HostConfig']['CgroupParent']!=parent or info['Config']['Image']!=r['image']:
                raise RuntimeError('parent binding')
        if r.get('verify_joined_env') is True:
            if not parent or not handshake:
                raise ValueError('joined environment scope')
            if r.get('cold_prefix') is True:
                from admission26 import BOOT
                payload=r['launch'][r['launch'].index(r['image'])+1:]
                if info['Args']!=['-I','-S','-B','-c',BOOT,*payload]:
                    raise ValueError('cold prefix payload')
                r['created_payload']=info['Args'][5:]
            from launch_env import inspect_created
            r['created_environment']=inspect_created(info,r,cid)
        # Preserve final state even when /proc or the leaf vanished before discovery.
        try:
            if handshake:
                from admission26 import start
                start(cid, parent, root, r, policy['timeout'])
            elif parent:
                from runtime26 import launch_observed
                launch_observed(cid,parent,root,r,policy['timeout'])
            else:
                cmd('docker','start',cid)
                observe(cid,root,r,policy['timeout'])
        except Exception as exc:
            r.update(monitor_error=str(exc),monitor_errno=getattr(exc,'errno',None),
                     measurement='INCONCLUSIVE')
            retain_exit(cid,r)
            raise
        info=json.loads(cmd('docker','inspect',cid))[0]
        r.update(mounts=info['Mounts'],state=info['State'],image_id=info['Image'],after=space(root),
                 cache_bytes=int(cmd('sudo','du','-sb',root/'tmp').split()[0]))
        capture_logs(cid,r)
        if r.get('log_encoding_error'):
            raise RuntimeError('raw log encoding')
        state=r['state']
        from docker_exit import match
        match(info,cid,r)
        return sp.CompletedProcess(args,state['ExitCode'],r['stdout'],r['stderr'])
    finally:
        remove(cid,r)

def main():
    dest=Path(os.environ['RUNNER_TEMP'])/'build26'
    dest.mkdir()
    with tempfile.TemporaryDirectory() as td:
        f=Path(td)
        f.chmod(0o755)
        (f/'probe.c').write_text('int main(void){return 0;}')
        (f/'probe.rs').write_text('fn main(){}')
        cmd('cc','-static',f/'probe.c','-o',f/'c')
        cmd('rustc','-C','target-feature=+crt-static',f/'probe.rs','-o',f/'rust')
        # Only compiler files for trusted fixtures, never a host toolchain bind.
        shutil.copy2(cmd('cc','-print-prog-name=cc1'),f/'cc1')
        rust=Path(cmd('rustc','--print','sysroot'))
        (f/'bin').mkdir()
        (f/'lib').mkdir()
        shutil.copy2(rust/'bin/rustc',f/'bin/rustc')
        for lib in (rust/'lib').glob('*.so*'):
            if lib.is_file():shutil.copy2(lib,f/'lib'/lib.name)
        target='lib/rustlib/x86_64-unknown-linux-gnu/lib'
        shutil.copytree(rust/target,f/target)
        # GCC's internal compiler requires these shared libraries on slim images.
        for line in cmd('ldd',f/'cc1').splitlines():
            if '=>' in line and line.split()[0].startswith(('libisl','libmpc','libmpfr','libgmp','libzstd')):
                shutil.copy2(line.split()[2],f/'lib'/line.split()[0])
        (f/'versions').write_text(cmd('cc','--version')+'\n'+cmd('rustc','--version'))
        for v,image in json.loads((base.parent/'audit25/images.json').read_text()).items():
            for i in range(4):
                uid=f'compile-{v}-{i}'
                r=dict(execution_id=uid,key=['synthetic-'+uid,v,'linux/amd64'],stage='compile',
                    image=image,fingerprint=fingerprint,run_id=os.environ['GITHUB_RUN_ID'],
                    attempt=os.environ['GITHUB_RUN_ATTEMPT'],commit=os.environ['GITHUB_SHA'],synthetic=True)
                try:
                    with scratch(r) as root:
                        result=execute(root,r,['-v',str(f)+':/fixture:ro','-v',str(base/'build_probe.py')+':/probe.py:ro',
                                               image,'python','-B','/probe.py',v])
                        print(uid,r['admission'],result.stdout,result.stderr,flush=True)
                        result.check_returncode()
                finally:
                    with (dest/(uid+'.json')).open('x') as out:json.dump(r,out)
if __name__=='__main__':main()
