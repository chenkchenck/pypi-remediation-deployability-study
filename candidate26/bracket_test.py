import os,json
from cell26 import scratch,execute,base,fingerprint,cmd,Path
out=Path(os.environ['RUNNER_TEMP'])/'terminal'
out.mkdir()
for v,image in json.loads((base.parent/'audit25/images.json').read_bytes()).items():
    cmd('docker','pull','--platform','linux/amd64',image)
    for stage,program in [('short','pass'),('ordinary','import time; time.sleep(1)'),('exit137','import time;time.sleep(1);raise SystemExit(137)')]:
        r=dict(synthetic=True,stage=stage,image=image,python_version=v,execution_id=v+'-'+stage,
            commit=os.environ['GITHUB_SHA'],run_id=os.environ['GITHUB_RUN_ID'],attempt=os.environ['GITHUB_RUN_ATTEMPT'],fingerprint=fingerprint)
        try:
            with scratch(r) as root:
                try:
                    proc=execute(root,r,[image,'python','-B','-c',program],lifetime_image=image)
                except (RuntimeError,FileNotFoundError,ProcessLookupError) as exc:
                    r['error']=str(exc)
                    if stage!='short' or str(exc) not in ('monitor missed process','no host samples') and not isinstance(exc,(FileNotFoundError,ProcessLookupError)):raise
                    assert r['state']['ExitCode']==0 and not r['state']['OOMKilled']
                    assert r['monitor_status']=='confirmed_exit_incomplete_sampling'
                    assert 'stdout_b64' in r and 'stderr_b64' in r
                    r['measurement']='INCONCLUSIVE'
                else:
                    assert proc.returncode==(137 if stage=='exit137' else 0) and not r['state']['OOMKilled']
                    r['measurement']='sampled'
                assert not any(r['parent_delta'].values()) and r['anchor_removed'] and r['removed']
            assert r['cleanup']
        finally:
            with (out/(r['execution_id']+'.json')).open('x') as f:json.dump(r,f)
