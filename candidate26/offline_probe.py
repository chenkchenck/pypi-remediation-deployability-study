"""Trusted byte-only mount check. No package imports, no install or endpoint."""
import json
from onefile import pinned

DEST='/mnt/offline_cache'
PROGRAM="""import errno,hashlib,json,os,sys
from pathlib import Path
directory=Path('/mnt/offline_cache')
name,pin=sys.argv[1:]
path=directory/name
if os.getuid()!=65534 or list(directory.iterdir())!=[path]:
    raise RuntimeError('scope')
if hashlib.sha256(path.read_bytes()).hexdigest()!=pin:
    raise RuntimeError('digest')
if not os.statvfs(directory).f_flag & os.ST_RDONLY:
    raise RuntimeError('writable mount')
errors=[]
for target,flags in [(path,os.O_WRONLY),(directory/'probe.tmp',os.O_WRONLY|os.O_CREAT|os.O_EXCL)]:
    try:
        fd=os.open(target,flags)
    except OSError as exc:
        if exc.errno not in (errno.EROFS,errno.EACCES):raise
        errors.append(exc.errno)
    else:
        os.close(fd)
        raise RuntimeError('write allowed')
print(json.dumps(dict(readonly=True,uid=os.getuid(),sha256=pin,write_errno=errors,
                      python=sys.version.split()[0],synthetic=True,production_eligible=False)))
"""


def command(image):
    url,_,pin=pinned(False)
    return [image,'python','-ISB','-c',PROGRAM,url.rsplit('/',1)[1],pin]


def validate(raw,version):
    import errno
    from request_window import require,unique
    data=json.loads(raw,object_pairs_hook=unique)
    require(data['synthetic'] is True and data['production_eligible'] is False
            and data['uid']==65534 and data['readonly'] is True
            and data['sha256']==pinned(False)[2] and data['python'].startswith(version+'.')
            and len(data['write_errno'])==2 and all(n in (errno.EROFS,errno.EACCES)
            for n in data['write_errno']),'offline mount probe')
    return data
