"""Read only. Do not extract or import any archive member."""
from pathlib import Path
import hashlib,json,zipfile
if not __debug__:raise RuntimeError('assertions disabled')
root=Path('raw')
sha='eb6456538c5f693826e94cd0f28837800f6fef68'
pins={'3.11':(17436604061,'976825fb42478934460b0c31d38c07dd29220077bbde7b55f83b84ef500904fc'),
      '3.12':(17437847486,'152cada06110d9520ecf241993bdef4bc0d41b9661a2ff7fb0f8933e2307d4d0'),
      '3.13':(17438675504,'a338764f89916de22c3043b31eabd0ee1b1d7bbee0ab2a0f111e7028f4cf9bb1')}
for run,wf,count in [(50802038287,'predelete26',3),(50802038314,'tests',1)]:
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
        assert z.read('identity').decode().split()==[sha,'50802038287','1','trial']
    print(v,aid,h)
