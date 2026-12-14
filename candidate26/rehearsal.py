"""Exercise ContainerSandboxRunner on trusted synthetic data only; no production entry."""
import hashlib,json,os,stat,subprocess,sys,tempfile,zipfile
from pathlib import Path
from cell26 import scratch,execute,base,fingerprint
sys.path.insert(0,str(base.parent/'audit25'))
from verify import extract,verify,IMAGES,check
stages='metadata_verification artifact_acquisition artifact_integrity_verification compatibility_inspection dependency_resolution dependency_acquisition build_and_installation import_smoke_test evidence_archival'.split()

def prepare(temp):
    release=temp/'release'
    extract(release)
    verify(release)
    import shutil
    src=temp/'candidate-src'
    shutil.copytree(release/'package/src',src)
    host=src/'stage2_framework/host_runner.py'
    text=host.read_text()
    old='oom = exit_code in {137, 247}'
    check(text.count(old)==1,'baseline drift')
    host.write_text(text.replace(old,'oom = proc.oom_killed'))
    sys.path.insert(0,str(src))
    cache=temp/'fixture'
    cache.mkdir(mode=0o755)
    path=cache/'fixture-1-py3-none-any.whl'
    prefix='fixture-1.dist-info/'
    files={'fixture.py':'VALUE=1\n',prefix+'METADATA':'Metadata-Version: 2.1\nName: fixture\nVersion: 1\n',
           prefix+'WHEEL':'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n'}
    files[prefix+'RECORD']=''.join(k+',,\n' for k in [*files,prefix+'RECORD'])
    with zipfile.ZipFile(path,'w') as z:
        for k,b in files.items():z.writestr(zipfile.ZipInfo(k),b)
    return path

def replay(temp,path,v,image,dest, *, admitted=False):
    from stage2_framework.host_runner import ContainerSandboxRunner
    from stage2_framework.sandbox_runner import SandboxConfig
    target=dict(target_id='synthetic-fixture',canonical_name='fixture',canonical_version='1',
                artifact_filename=path.name,artifact_sha256=hashlib.sha256(path.read_bytes()).hexdigest())
    cfg=SandboxConfig('ephemeral_vm_docker',image.split('@')[1],v,memory_mb=4096)
    cell=dict(synthetic=True,run_id=os.environ['GITHUB_RUN_ID'],attempt=os.environ['GITHUB_RUN_ATTEMPT'],
              commit=os.environ['GITHUB_SHA'],image=image,fingerprint=fingerprint,
              key=[target['target_id'],v,'linux/amd64'],records=[])
    def adapter(args,timeout):
        check(timeout==180 and args[:3]==['docker','run','--rm'] and '--network=none' in args,'offline only')
        inner=args[args.index(image)+1:]
        launch=['--env=PIP_NO_INDEX=1','--env=PIP_FIND_LINKS=/mnt/offline_cache',
                f'--volume={path.parent}:/mnt/cache:ro',f'--volume={path.parent}:/mnt/offline_cache:ro',
                image,*inner]
        proc=execute(root,r,launch,lifetime_image=image)
        proc.oom_killed=r['state']['OOMKilled']
        if r.get('timeout'):raise subprocess.TimeoutExpired(args,timeout,output=proc.stdout,stderr=proc.stderr)
        if stage=='dependency_resolution' and not proc.returncode:
            # Copy through a bounded regular descriptor, never follow a package-provided link.
            fd=os.open(root/'report/pip_report.json',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
            with os.fdopen(fd,'rb') as stream:
                s=os.fstat(fd)
                check(stat.S_ISREG(s.st_mode) and s.st_nlink==1 and 0<s.st_size<2**24,'report type')
                report=stream.read()
            r['report']=json.loads(report)
            destdir=runner._execution_report_dir(target,cfg,r['execution_id'])
            with (destdir/'pip_report.json').open('xb') as f:f.write(report)
        return proc
    runner=ContainerSandboxRunner('docker',path.parent,path.parent,image_ref_map=IMAGES,
                                 exec_fn=adapter,execution_id_factory=lambda:r['execution_id'])
    try:
        with scratch(cell) as root:
            for stage in stages:
                r=dict(stage=stage,python_version=v,image=image,execution_id=f'fixture-{v}-{stage}')
                if admitted:
                    r.update(synthetic=True, admission_probe=True, run_id=cell['run_id'],
                             attempt=cell['attempt'], commit=cell['commit'], fingerprint=fingerprint)
                cell['records'].append(r)
                result=runner.run_stage(stage,target,cfg,offline_mode=True)
                check(result.success and not result.measurement_tool_error and not result.oom_killed
                      and result.execution_id==r['execution_id'],str(result))
                print(v,stage,'PASS',flush=True)
    finally:
        with (dest/(v+'.json')).open('x') as f:json.dump(cell,f)

if __name__=='__main__':
    dest=Path(os.environ['RUNNER_TEMP'])/'replay26'
    dest.mkdir()
    with tempfile.TemporaryDirectory() as td:
        temp=Path(td)
        path=prepare(temp)
        for v,image in IMAGES.items():replay(temp,path,v,image,dest)
