"""Owner-side static verification only. No import or extraction of candidate code."""
import hashlib,io,json,zipfile,sys,stat
from pathlib import Path
from collections import Counter
here=Path(__file__).resolve().parent
def need(ok,why):
    if not ok:raise ValueError(why)
def sha(b):return hashlib.sha256(b).hexdigest()
def readzip(raw):
    import unicodedata
    files={}
    names={}
    dirs=set()
    need(0<len(raw)<=66*1024**2,'archive size')
    with zipfile.ZipFile(io.BytesIO(raw)) as z:
        need(0<len(z.infolist())<=8192 and sum(i.file_size for i in z.infolist())<64*1024**2,'size')
        for i in z.infolist():
            k=i.filename
            parts=k.split('/')
            need(i.orig_filename==k and len(k)<=1024 and len(parts)<=64 and
                 not any(c in k for c in '\\:') and k.isprintable() and
                 not (i.external_attr & 0x10 or i.flag_bits & 1) and
                 i.compress_type in (zipfile.ZIP_STORED,zipfile.ZIP_DEFLATED) and
                 stat.S_IFMT(i.external_attr>>16) in (0,stat.S_IFREG),'member')
            for j,part in enumerate(parts,1):
                path='/'.join(parts[:j])
                key=unicodedata.normalize('NFKC',path).casefold()
                need(part and part==part.rstrip(' .') and part.casefold()!='__pycache__' and
                     unicodedata.normalize('NFKC',part)==part and
                     names.setdefault(key,path)==path and path not in files,'member')
                if j<len(parts):dirs.add(path)
            need(k not in dirs,'member')
            files[k]=z.read(i)
    return files
def provenance(ref,run,artifact,raw):
    need(run['id']==ref['run'] and run['run_attempt']==ref['attempt']==1 and run['head_sha']==ref['commit']
         and run['repository']['full_name']==ref['repo'] and run['event']=='push'
         and run['path']==ref['workflow'] and run['head_branch']==ref['branch']
         and run['conclusion']=='success','run')
    wr=artifact['workflow_run']
    need(wr['id']==ref['run'] and wr['head_sha']==ref['commit'] and not artifact['expired']
         and artifact['id']==ref['artifacts'][artifact['name']]['id']
         and 'sha256:'+sha(raw)==artifact['digest']==ref['artifacts'][artifact['name']]['digest'],'artifact')