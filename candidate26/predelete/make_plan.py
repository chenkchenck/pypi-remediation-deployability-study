"""Unprivileged fixture builder. No commands or wheels from result archives."""
import base64,hashlib,json,sys,tempfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]))
from rehearsal import prepare,IMAGES,stages
import dependency_chain as chain

def build(temp,version='3.11'):
    fixture=prepare(temp)
    from stage2_framework.host_runner import ContainerSandboxRunner
    from stage2_framework.sandbox_runner import SandboxConfig
    image=IMAGES[version]
    cfg=SandboxConfig('ephemeral_vm_docker',image.split('@')[1],version,memory_mb=4096)
    name='consumer-1-py3-none-any.whl'
    files={name:chain.wheel('consumer'),chain.BRIDGE:chain.wheel('bridge'),chain.LEAF:fixture.read_bytes()}
    if {k:chain.sha(v) for k,v in files.items()}!={name:chain.TARGET,**chain.PINS}:
        raise ValueError('synthetic input drift')
    target=dict(target_id='synthetic-private',canonical_name='consumer',canonical_version='1',
                artifact_filename=name,artifact_sha256=chain.TARGET)
    runner=ContainerSandboxRunner('docker',temp/'inputs',temp/'fixture',site_base_dir=temp/'site',
                                  report_base_dir=temp/'reports',image_ref_map=IMAGES)
    plan={}
    for stage in stages[:4]+stages[6:]:
        args=runner._build_stage_command(stage,target,cfg,True)
        plan[stage]=args[args.index(image)+1:]
        if plan[stage][0]!='python':raise ValueError('unexpected executable')
    return json.dumps(dict(image=image,commands=plan,files={k:base64.b64encode(v).decode() for k,v in files.items()}),
                      separators=(',',':')).encode()

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as temp:
        data=build(Path(temp),sys.argv[2] if len(sys.argv)==3 else '3.11')
        with Path(sys.argv[1]).open('xb') as f:f.write(data)
        print(hashlib.sha256(data).hexdigest())
