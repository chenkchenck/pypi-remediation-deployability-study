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
    from cold_control import CLIENTS
    from request_window import require,unique
    data=json.loads(raw,object_pairs_hook=unique)
    require(data['synthetic'] is True and data['production_eligible'] is False
            and data['uid']==65534 and data['readonly'] is True
            and data['sha256']==pinned(False)[2] and data['python']==CLIENTS[version][0]
            and len(data['write_errno'])==2 and all(n in (errno.EROFS,errno.EACCES)
            for n in data['write_errno']),'offline mount probe')
    return data


def launch(root,image):
    return ['--volume='+str(root/'offline')+':'+DEST+':ro',
            '--env=PIP_DISABLE_PIP_VERSION_CHECK=1','--env=PIP_NO_INDEX=1',
            '--env=PIP_FIND_LINKS='+DEST,*command(image)]


def binding(cell):
    import hashlib
    from request_window import canonical
    receipt=hashlib.sha256(canonical(cell['offline_handoff'])).hexdigest()
    return dict(stage='offline_byte_probe',target_id=cell['key'][0],python_version=cell['key'][1],
                handoff_sha256=receipt,expected_loop=cell['loop'],admission_probe=True,
                synthetic=True,production_eligible=False,verify_joined_env=True,
                **{k:cell[k] for k in ('commit','run_id','attempt','image','fingerprint')})


def run(cell,root):
    import uuid
    from cell26 import execute
    from cold_cache import verify_offline
    from request_window import require
    require(cell['proxy_removed'] is True and cell['synthetic'] is True
            and cell['production_eligible'] is False and len(cell['records'])==2,'probe scope')
    verify_offline(root/'offline',cell['offline_handoff'])
    row=dict(binding(cell),execution_id=uuid.uuid4().hex,cache_sources={DEST:str(root/'offline')},
             launch=launch(root,cell['image']))
    cell['records'].append(row)
    proc=execute(root,row,row['launch'],'none',lifetime_image=row['image'])
    proc.check_returncode()
    from stage_review import check_cold_transition
    check_cold_transition(row)
    verify_offline(root/'offline',cell['offline_handoff'])
    row['probe_result']=validate(row['stdout'],row['python_version'])


def review(cell):
    from pathlib import Path
    from request_window import canonical,require
    from offline_snapshot import review_binds
    a,b,row=cell['records']
    require(all(canonical(row[k])==canonical(v) for k,v in binding(cell).items())
            and len({r['execution_id'] for r in (a,b,row)})==3
            and row['runtime_contract']['NetworkMode']=='none'
            and row['created_environment']['role']=='offline'
            and row['created_environment']['image_id']==row['image_id']
            and row['quota_device']==cell['loop'],'offline probe binding')
    root=Path(row['cache_sources'][DEST]).parent
    require(root.is_absolute() and '..' not in root.parts and
            row['cache_sources']=={DEST:str(root/'offline')} and row['launch']==launch(root,row['image'])
            and all(any(m['Destination']=='/tmp' and m['Source']==str(root/'tmp')
                        for m in r['mounts']) for r in (a,b)),'offline probe volume')
    review_binds(row,row['mounts'],root,row['cache_sources'])
    require(canonical(validate(row['stdout'],row['python_version']))==canonical(row['probe_result']),
            'offline probe result')
