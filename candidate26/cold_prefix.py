"""Frozen first four stages on the local constant-only consumer. No network."""
from pathlib import Path
import uuid
import cold_target
from request_window import require
from rehearsal import stages
from offline_snapshot import review_binds

PREFIX=stages[:4]


def commands(version,tail=False):
    # Build only from the checked release in a fresh interpreter, never from receipts.
    import json,subprocess,sys
    raw=subprocess.check_output([sys.executable,'-ISB','-c',"""
import sys,tempfile,json
from pathlib import Path
sys.path.insert(0,sys.argv[1])
from rehearsal import extract,verify,IMAGES,stages
import cold_target
with tempfile.TemporaryDirectory() as d:
    root=Path(d)
    release=root/'release'
    extract(release)
    verify(release)
    sys.path.insert(0,str(release/'package/src'))
    from stage2_framework.host_runner import ContainerSandboxRunner
    from stage2_framework.sandbox_runner import SandboxConfig
    v=sys.argv[2]
    image=IMAGES[v]
    config=SandboxConfig('ephemeral_vm_docker',image.split('@')[1],v,memory_mb=4096)
    target=dict(target_id='synthetic-cold',**cold_target.identity())
    runner=ContainerSandboxRunner('docker',root/'inputs',root/'offline',site_base_dir=root/'site',
                                 report_base_dir=root/'report',image_ref_map=IMAGES)
    result={}
    for stage in (stages[6:] if sys.argv[3]=="tail" else stages[:4]):
        argv=runner._build_stage_command(stage,target,config,True)
        if '--network=none' not in argv:raise ValueError('prefix egress')
        result[stage]=argv[argv.index(image):]
    verify(release)
    print(json.dumps(result))
""",str(Path(__file__).resolve().parent),version,"tail" if tail else "start"],timeout=20)
    return json.loads(raw)


def spec(cell,root,stage,command):
    inputs={'/mnt/cache':str(root/'inputs'),'/mnt/offline_cache':str(root/'offline')}
    flags=['--volume='+src+':'+dest+':ro' for dest,src in inputs.items()]
    flags+=['--env=PIP_DISABLE_PIP_VERSION_CHECK=1','--env=PIP_NO_INDEX=1','--env=PIP_FIND_LINKS=/mnt/offline_cache']
    return dict(stage=stage,target_id=cell['key'][0],python_version=cell['key'][1],
                cold_prefix=True,target=cold_target.identity(),expected_loop=cell['loop'],admission_probe=True,
                synthetic=True,production_eligible=False,verify_joined_env=True,
                cache_sources=inputs,launch=flags+command,
                **{k:cell[k] for k in ('commit','run_id','attempt','image','fingerprint')})


def run(cell,root):
    from cell26 import execute
    require(cell['synthetic'] is True and cell['production_eligible'] is False
            and not cell['records'] and 'proxy_id' not in cell,'prefix scope')
    from offline_snapshot import directory_ok
    require(directory_ok(root/'offline',0o755) and not any((root/'offline').iterdir()),'prefix contamination')
    plan=commands(cell['key'][1])
    for stage in PREFIX:
        cold_target.verify_input(root)
        row=dict(spec(cell,root,stage,plan[stage]),execution_id=uuid.uuid4().hex)
        cell['records'].append(row)
        execute(root,row,row['launch'],'none',lifetime_image=row['image']).check_returncode()
        from stage_review import check_cold_transition
        check_cold_transition(row)
        cold_target.verify_input(root)
        require(not any((root/'offline').iterdir()),'prefix contamination')


def review(cell):
    rows=cell['records']
    require(len(rows)==7 and len({r['execution_id'] for r in rows})==7,'prefix coverage')
    root=Path(rows[-1]['cache_sources']['/mnt/offline_cache']).parent
    plan=commands(cell['key'][1])
    for stage,row in zip(PREFIX,rows[:4],strict=True):
        expected=spec(cell,root,stage,plan[stage])
        require(all(row[k]==v for k,v in expected.items()) and
                row['created_payload']==plan[stage][1:] and row['runtime_contract']['NetworkMode']=='none' and
                row['created_environment']['role']=='offline' and
                row['created_environment']['image_id']==row['image_id'] and
                row['quota_device']==cell['loop'],'prefix binding')
        review_binds(row,row['mounts'],root,row['cache_sources'])
        if stage=='artifact_integrity_verification':
            require(row['stdout'].strip()=='VERIFIED_ARTIFACT_SHA256='+row['target']['artifact_sha256'],
                    'prefix artifact')
