"""Read only. Do not extract or import any archive member."""
from pathlib import Path
import hashlib,json,zipfile
if not __debug__:raise RuntimeError('assertions disabled')
root=Path('raw')
sha='881a33745dbe7139f06728b9124020ecde142c81'
pins={'3.12': (17885366610, '4c1aabbadaad92d26e6ca9605dd46ecd50e04a3db649a87b119a217672d5ccee'), '3.13': (17885295708, '6e693ee268e341a8006ecbe08f3e0fe6a771777f7cb24091480a8a9ace024800'), '3.11': (17885266578, 'b4c2c7de2a79403da4ea2c8cf1414dcdfdaa22f1cc2ef3b10d569adc85afda1e')}
for run,wf,count in [(51879465047,'predelete26',3),(51879465068,'tests',1)]:
    r=json.loads((root/f'{run}.run.json').read_bytes())
    assert r['head_sha']==sha and r['id']==run and r['run_attempt']==1 and r['conclusion']=='success'
    assert r['repository']['full_name']=='chenkchenck/pypi-remediation-deployability-study'
    assert r['head_branch']=='stage2-terminal-evidence-rc6' and r['path']==f'.github/workflows/{wf}.yml'
    jobs=json.loads((root/f'{run}.jobs.json').read_bytes())['jobs']
    assert len(jobs)==len({j['id'] for j in jobs})==count
    assert all(j['run_id']==run and j['run_attempt']==1 and j['head_sha']==sha and j['conclusion']=='success' for j in jobs)
    if count==3: assert {j['name'] for j in jobs}=={f'trial ({v})' for v in pins}
for v,(aid,h) in pins.items():
    p=root/f'{aid}.zip'
    assert hashlib.sha256(p.read_bytes()).hexdigest()==h
    with zipfile.ZipFile(p) as z:
        assert z.testzip() is None and len(z.namelist())==len(set(z.namelist()))
        assert z.read('identity').decode().split()==[sha,'51879465047','1','trial']
    print(v,aid,h)
