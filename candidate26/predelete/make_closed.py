"""Build the two isolated fixtures as the unprivileged workflow user."""
import base64,hashlib,json,sys,tempfile
from pathlib import Path
from make_plan import build,IMAGES,stages
import request_window,cache_admission

def generate(tmp,v):
    plan=json.loads(build(tmp,v))
    from stage2_framework.host_runner import ContainerSandboxRunner
    from stage2_framework.sandbox_runner import SandboxConfig
    image=IMAGES[v]
    cfg=SandboxConfig('ephemeral_vm_docker',image.split('@')[1],v,memory_mb=4096,
        proxy_url='http://172.30.0.2:18080/simple/',internal_network_name='fixture26-'+'a'*32)
    runner=ContainerSandboxRunner('docker',tmp/'inputs',tmp/'fixture',site_base_dir=tmp/'site',
                                  report_base_dir=tmp/'reports',image_ref_map=IMAGES)
    name='consumer-1-py3-none-any.whl'
    target=dict(target_id='synthetic-private',canonical_name='consumer',canonical_version='1',
        artifact_filename=name,artifact_sha256=hashlib.sha256(base64.b64decode(plan['files'][name])).hexdigest())
    cmds={}
    for stage in stages[4:6]:
        args=runner._build_stage_command(stage,target,cfg,False,report_dir=tmp/'reports')
        cmds[stage]=args[args.index(image)+1:]
    src=tmp/'release/package/src'
    request_window.install(src)
    cache_admission.install(src)
    sources={str(p.relative_to(src)):base64.b64encode(p.read_bytes()).decode() for p in sorted(src.rglob('*.py'))}
    return json.dumps(dict(image=image,target=target,commands=cmds,sources=sources),separators=(',',':')).encode()

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as t:
        data=generate(Path(t),sys.argv[2])
        with Path(sys.argv[1]).open('xb') as f:f.write(data)
        print(hashlib.sha256(data).hexdigest())
