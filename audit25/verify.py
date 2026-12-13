"""Run only from the workflow checkout with python -I. Never import artifact code."""
import hashlib, json, stat, zipfile, io, csv, tomllib
from pathlib import Path
from collections import Counter

ROOT = Path(__file__).resolve().parents[1]
ARCHIVE = ROOT / 'stage2-framework-v0.2.24-internal-route-attestation.zip'
SHA = '0a8b5a9b048695e82605baf79b8d8adc47a9a54b5586cf25daa7e011091b2df6'
P2 = 'data/p2_target_results.csv'
WF = '.github/workflows/stage2_run.yml'
VERSIONS = ('3.11','3.12','3.13')
PLATFORM = 'linux-x86_64-glibc-container'
DIR = ROOT / 'audit25'
IMAGES = json.loads((DIR/'images.json').read_bytes())
BASE = '78e22a52b9683b0637e4e3d0ab1418a345bba8db'

def check(ok, reason):
    if not ok:
        raise ValueError(reason)

def sha(data):
    return hashlib.sha256(data).hexdigest()

def digest(p):
    return sha(p.read_bytes())

def encode(x):
    return json.dumps(x, sort_keys=True, allow_nan=False).encode()

def write(p,x):
    p.write_bytes(encode(x))

def read(p):
    return json.loads(p.read_bytes())

def authority():
    raw=ARCHIVE.read_bytes()
    check(len(raw)==579231 and sha(raw)==SHA,'archive identity')
    files={}
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        for entry in z.infolist():
            n=entry.filename
            check(n not in files and not set(n.split('/')) & {'','.','..','__pycache__'}
                  and not n.endswith('.pyc') and '\\' not in n and ':' not in n
                  and stat.S_IFMT(entry.external_attr>>16) in (0,stat.S_IFREG),'unsafe ZIP member')
            files[n]=z.read(entry)
    inv={k:[len(v),sha(v)] for k,v in files.items()}
    sums=files['SHA256SUMS.txt'].decode().splitlines()
    check(len(inv)==73 and len(sums)==72 and set(sums)=={
        f'{v[1]}  ./{k}' for k,v in inv.items() if k!='SHA256SUMS.txt'},'internal manifest')
    check(tomllib.loads(files['pyproject.toml'].decode())['project']['version']=='0.2.24','version')
    check(files[P2]==(ROOT/P2).read_bytes(),'input digest')
    cohort=list(csv.DictReader(io.StringIO(files[P2].decode('utf-8-sig'))))
    check(len({r['target_id'] for r in cohort})==420 and Counter(r['usability_status'] for r in cohort)
          ==dict(usable=383,not_found=33,no_files=2,yanked_release=2),'cohort')
    return inv,files

def extract(root):
    inv, files=authority()
    root.mkdir()
    write(root/'inventory.json',inv)
    for n,b in files.items():
        p=root/'package'/n
        p.parent.mkdir(exist_ok=True,parents=True)
        p.write_bytes(b)
    verify(root)

def verify(root):
    inv,_=authority()
    check(not root.is_symlink() and {p.name for p in root.iterdir()}=={'inventory.json','package'},'untrusted artifact member')
    pkg=root/'package'
    check(not pkg.is_symlink() and not (root/'inventory.json').is_symlink(),'symlink')
    seen=set()
    dirs={str(d) for n in inv for d in Path(n).parents}
    for p in pkg.rglob('*'):
        n=str(p.relative_to(pkg))
        check(not p.is_symlink(),'symlink')
        if p.is_dir():
            check(n in dirs,'unexpected directory')
            continue
        check(n in inv and p.is_file() and p.stat().st_nlink==1,'unexpected file')
        check([p.stat().st_size,digest(p)]==inv[n],'source digest '+n)
        seen.add(n)
    check(seen==set(inv),'missing source')
    check((root/'inventory.json').read_bytes()==encode(inv),'inventory mismatch')
    return sha(encode(inv))

def rows(p):
    check(p.is_file(),'missing '+p.name)
    check(p.stat().st_size,'empty '+p.name)
    with p.open(encoding='utf-8-sig',newline='') as f:
        data=list(csv.DictReader(f,strict=True)) if p.suffix=='.csv' else [json.loads(s) for s in f if s.strip()]
    check(data and all(isinstance(r,dict) and r and None not in r and None not in r.values() if p.suffix=='.csv' else isinstance(r,dict) and r for r in data),'invalid records')
    return data

def keys(records,expected):
    actual=[]
    for r in records:
        platform=r.get('platform_profile')
        if 'architecture' in r:
            check((r['os'],r['architecture'])==('linux','amd64'),'wrong platform')
            platform=r.get('platform_profile',PLATFORM)
        actual.append((r['target_id'],r['python_version'],platform))
    observed=set(actual)
    issues=dict(missing=len(expected-observed),extra=len(observed-expected),
                duplicate=len(actual)-len(observed),wrong_platform=sum(k[2]!=PLATFORM for k in actual))
    check(not any(issues.values()),str({k:v for k,v in issues.items() if v}))

def compare(actual,expected):
    for k,v in expected.items():
        check(encode(actual.get(k))==encode(v),'binding '+k)

def image(r):
    check(r['image_digest']==IMAGES[r['python_version']].split('@')[1],'image digest')

def authorize(record,expected,now,revoked=False):
    check(record,'missing authorization')
    check(not revoked,'revoked')
    compare(record,expected)
    check(record['issued_at']<=now<record['expires_at']==record['issued_at']+86400,'expired')
    check(record['run_attempt']=='1','replay')
