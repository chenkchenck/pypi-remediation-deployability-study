"""Read only. Do not extract or import any archive member."""
from pathlib import Path
import hashlib,json,zipfile
if not __debug__:raise RuntimeError('assertions disabled')
root=Path('raw')
sha='df6efe8fbb6c3160f041a433523adfc4968ef537'
pins={'3.12': (17439370134, 'b58ce1580531068bc1ce82ad03e7cec182c0c38189863e4151da6552ed3d505b'), '3.13': (17439031852, 'bb224bf7df5ddf8475e36064f7ca28f732a80b049db4af8eeb70f73b4f7f2b20'), '3.11': (17438586925, '4de6c1b2cb49dc2ea7d6164ad38fc5bb0cf95639d07f08bf42dbc731f349d9d2')}
for run,wf,count in [(50803439506,'predelete26',3),(50803439515,'tests',1)]:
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
        assert z.read('identity').decode().split()==[sha,'50803439506','1','trial']
    print(v,aid,h)
