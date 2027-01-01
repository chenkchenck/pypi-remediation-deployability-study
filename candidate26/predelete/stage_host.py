"""Offline synthetic staging only. Invoke from reviewed checkout as an unprivileged user."""
import hashlib,json,os,stat,subprocess,sys,tempfile
from pathlib import Path
HERE=Path(__file__).resolve().parent
ROOT=HERE.parents[1]
ZIP='stage2-framework-v0.2.24-internal-route-attestation.zip'
PINS={'data/p2_target_results.csv':'0c67c1c3badf7ba15f90205fa7a1d8718bcaeff9fbec8c91723f1b756b087617',ZIP:'0a8b5a9b048695e82605baf79b8d8adc47a9a54b5586cf25daa7e011091b2df6',
      'audit25/images.json':'989d8b05d82fb81b7234fa4362fa2b6221004475593979a1905934126c3463be'}

def stage(dest):
    dest.mkdir(mode=0o700)
    modules=(HERE/'host_files.txt').read_text().splitlines()
    files={k:'host/'+k for k in (*PINS,'audit25/verify.py')}
    for k in modules+['resources.json','predelete/observe']:
        path=Path(k)
        if path.parent not in (Path('.'),Path('predelete')) or path.name.startswith('.'):
            raise ValueError('host inventory')
        files['candidate26/'+k]=path.name if path.parent.name=='predelete' or k=='scope_binding.py' else 'host/candidate26/'+k
    if len(files)!=len(modules)+len(PINS)+3 or len(set(files.values()))!=len(files):raise ValueError('duplicate')
    pins={}
    for key,name in files.items():
        p=ROOT/key
        if p.resolve()!=p or not stat.S_ISREG(p.lstat().st_mode):raise ValueError('source path')
        raw=p.read_bytes()
        digest=hashlib.sha256(raw).hexdigest()
        if key in PINS and PINS[key]!=digest:raise ValueError('fixed input')
        q=dest/name
        q.parent.mkdir(mode=0o700,parents=True,exist_ok=True)
        with q.open('xb') as f:f.write(raw)
        q.chmod(0o500 if name=='observe' else 0o400)
        pins[name]=digest
    return pins

PROBE="""
import sys,os,json
from pathlib import Path
root=Path(sys.argv[1])
sys.path[:0]=[str(root),str(root/'host/candidate26')]
import trial,host_reader,cold_launch,cold_source,private_network_review,diskprobe,stage_probe,stage_replay,layer_trial
from cold_schedule import Schedule,CONFIG
blobs=cold_source.build()
class Stub:
    def __call__(self,*args):raise AssertionError('no daemon')
    def read_policy(self):raise AssertionError('no firewall access')
    def resolve_public(self):raise AssertionError('no DNS')
cases=trial.cold_inputs('--cold-nine',Stub(),blobs)
trial.anchor_program()
import cell_window
token=trial._cold_observers.set(object())
try:
    if trial.anchor_program()!=cell_window.ANCHOR_CMD[-1] or cell_window.plan(1)['order']!=list(cases):
        raise ValueError('cold timing')
finally:trial._cold_observers.reset(token)
for v,image in CONFIG.items():
    os.environ['FIXTURE_PYTHON']=v
    uid='a'*32
    volume=dict(execution_id=uid,volume_guard=dict(binding=dict(execution=uid)),
                key=['synthetic-private',image,'linux/amd64'],records=[],fingerprint=diskprobe.fingerprint)
    schedule=Schedule(volume,image)
    schedule.verify(volume,image)
    if tuple(schedule.argv)!=cases:raise ValueError('order')
    print(v,len(cases),'synthetic schedule only',cold_source.PIN)
"""

def check():
    if os.geteuid()==0:raise ValueError('unprivileged staging only')
    with tempfile.TemporaryDirectory() as d:
        dest=Path(d)/'stage2abcdefgh'
        pins=stage(dest)
        subprocess.run([sys.executable,'-ISB','-c',PROBE,str(dest)],cwd=d,check=True,timeout=60,
            env=dict(PATH='/usr/bin:/bin',HOME=d,TMPDIR=d,GITHUB_RUN_ID='1',GITHUB_RUN_ATTEMPT='1',GITHUB_SHA='f'*40))
        if pins!={str(p.relative_to(dest)):hashlib.sha256(p.read_bytes()).hexdigest()
                  for p in dest.rglob('*') if p.is_file()}:raise ValueError('staged drift')
        print(json.dumps(pins,sort_keys=True))

if __name__=='__main__':check()
