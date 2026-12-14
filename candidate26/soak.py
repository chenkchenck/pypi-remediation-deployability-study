"""193 sequential scratch cycles per version, one maximum planned shard."""
from cell26 import *
v=os.environ['VERSION']
image=json.loads((base.parent/'audit25/images.json').read_text())[v]
out=Path(os.environ['RUNNER_TEMP'])/'soak'
out.mkdir()
script="""import pathlib,os,time,sys
p=pathlib.Path('/tmp')
assert not list(p.iterdir())
for i in range(int(sys.argv[1])):
    (p/str(i)).write_bytes(bytes(1048576))
    tmp=p/'tmp'
    tmp.write_bytes(bytes(1048576))
    tmp.unlink()
    print(i,flush=True)
    time.sleep(1)
"""
for i,n in enumerate([49,48,48,48]):
    r=dict(synthetic=True,stage='soak',execution_id=f'{v}-{i}',image=image,cycles=n,python_version=v,
           run_id=os.environ['GITHUB_RUN_ID'],attempt=os.environ['GITHUB_RUN_ATTEMPT'],commit=os.environ['GITHUB_SHA'],fingerprint=fingerprint)
    try:
        with scratch(r) as root:
            execute(root,r,[image,'python','-B','-c',script,str(n)]).check_returncode()
            assert r['stdout'].splitlines()==list(map(str,range(n)))
            assert r['cache_bytes']>=n*1048576 and not any(r['observed_delta'].values())
            assert max(b['t']-a['t'] for a,b in zip(r['samples'],r['samples'][1:]))<3
            assert r['removed'] and not r['state']['OOMKilled']
        assert r['cleanup'] and r['host_recovered'][0]>=policy['host_reserve']
    finally:
        with (out/f'{i}.json').open('x') as f:json.dump(r,f)
