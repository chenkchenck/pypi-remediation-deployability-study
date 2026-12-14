"""Deterministic engineering source distribution. No production authorization."""
import hashlib,io,json,subprocess,sys,zipfile
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parents[1]/'audit25'))
from verify import ROOT,SHA,authority,check,sha
def git(*args):return subprocess.check_output(['git',*args],cwd=ROOT)
def build(dest):
    dest.mkdir(exist_ok=True)
    commit=git('rev-parse','HEAD').decode().strip()
    files={'baseline/'+k:v for k,v in authority()[1].items()}
    for name in git('ls-tree','-r','--name-only',commit,'candidate26','audit25','docs/STAGE2_V0225_SAP.md','.github/workflows/engineering26.yml').decode().splitlines():
        check(not name.startswith('/') and not set(name.split('/'))&{'','..','__pycache__'} and not name.endswith('.pyc'),'member')
        files[name]=git('show',commit+':'+name)
    files['BUILD.json']=json.dumps(dict(version='0.2.26-rc6',commit=commit,baseline_sha256=SHA,
        resource_sha256=sha(files['candidate26/resources.json']),formal_enabled=False),sort_keys=True).encode()
    files['SHA256SUMS.txt']=''.join(sha(v)+'  '+k+'\n' for k,v in sorted(files.items())).encode()
    def archive():
        data=io.BytesIO()
        with zipfile.ZipFile(data,'w') as z:
            for k,v in sorted(files.items()):z.writestr(zipfile.ZipInfo(k),v)
        return data.getvalue()
    raw=archive()
    check(raw==archive(),'nondeterministic build')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        check(z.namelist()==sorted(files) and all(z.read(k)==v for k,v in files.items()),'archive mismatch')
    p=dest/'Stage226-rc6-source.zip'
    p.write_bytes(raw)
    (dest/'source.sha256').write_text(sha(raw)+'  '+p.name+'\n')
    (dest/'rc5.diff').write_bytes(git('diff','--binary','d5947478f57b3c0a05d538bd4fafa52fa10db83a',commit))
    print(commit,len(files),sha(raw))
if __name__=='__main__':build(Path(sys.argv[1]))
