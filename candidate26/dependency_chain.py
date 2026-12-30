"""Closed synthetic dependency graph. Never accept paths or package code from the network."""
import base64
import hashlib
import io
import json
import re
import zipfile
from report_guard import check, unique

BRIDGE='bridge-1-py3-none-any.whl'
LEAF='fixture-1-py3-none-any.whl'
GRAPH={'consumer':'bridge','bridge':'fixture','fixture':None}
BASE='https://files.pythonhosted.org/'
INDEX='https://pypi.org/simple/'

def wheel(name):
    dep=GRAPH[name]
    check(dep is not None,'dependency')
    prefix=name+'-1.dist-info/'
    files={name+'.py':f'import {dep}\nVALUE={dep}.VALUE\nassert VALUE == 1\n',
           prefix+'METADATA':f'Metadata-Version: 2.1\nName: {name}\nVersion: 1\nRequires-Dist: {dep}==1\n\n',
           prefix+'WHEEL':'Wheel-Version: 1.0\nRoot-Is-Purelib: true\nTag: py3-none-any\n'}
    files[prefix+'RECORD']=''.join(k+',,\n' for k in [*files,prefix+'RECORD'])
    buf=io.BytesIO()
    with zipfile.ZipFile(buf,'w') as z:
        for k,v in files.items():z.writestr(zipfile.ZipInfo(k),v)
    return buf.getvalue()

def sha(data):
    return hashlib.sha256(data).hexdigest()

TARGET='95e2c5dcb718b9f8436dff661f892e91f26d060065ae70f23601c87ac0b88a95'
PINS={BRIDGE:'e7076d061331c28cca17ec6637aca623d6d685f178056540bd813cd110342b87',
      LEAF:'921c97e25521a06404038c2712fac80266a90e990304ab8b6b83b52e8995dc4a'}

def sources():
    out={}
    for filename,pin in PINS.items():
        name=filename.split('-')[0]
        url=INDEX+name+'/'
        data=json.dumps({'meta':{'api-version':'1.0'},'name':name,'files':[{
            'filename':filename,'url':BASE+filename,'hashes':{'sha256':pin}}]},sort_keys=True).encode()
        out[url]=('simple',sha((url+'|json').encode())+'.cache',sha(data))
        out[BASE+filename]=('files',filename,pin)
    return out

def events(raw,r):
    records=[json.loads(line,object_pairs_hook=unique) for line in raw.splitlines()]
    expected=sources()
    check([e['url'] for e in records]==list(expected),'upstream sequence')
    check(r['stage'] in ('dependency_resolution','dependency_acquisition'),'online stage')
    action='fetched_and_cached' if r['stage']=='dependency_resolution' else 'cache_hit'
    expected_integrity='fresh_verified' if action=='fetched_and_cached' else 'hit_verified'
    for e in records:
        check(e.get('integrity')==expected_integrity,'pre-serve integrity')
        _,file,pin=expected[e['url']]
        check(all(e[k]==r[k] for k in ('stage','target_id','execution_id','python_version','run_id'))
              and e['action']==action and re.fullmatch('[a-f0-9]{32}',e['event_id']),'proxy binding')
        check(e['filename']==file and e['sha256']==pin and type(e['bytes']) is int and e['bytes']>0,
              'dependency identity')
    check(len(set(e['event_id'] for e in records))==len(expected),'duplicate event')
    return records

def event_coverage(logs):
    size=len(sources())
    check(len(logs)==2 and all(len(log)==size for log in logs) and
          len({e['event_id'] for log in logs for e in log})==2*size,'event coverage')


def resolution(report,deps,ip):
    check(len(report['install'])==3 and len(deps)==2,'dependency count')
    seen=set()
    expected={}
    for item in report['install']:
        meta=item['metadata']
        name=meta['name']
        check(name in GRAPH and name not in seen and meta['version']=='1' and item['is_yanked'] is False
              and item['requested'] is (name=='consumer') and item['is_direct'] is (name=='consumer'),'graph node')
        seen.add(name)
        check(meta.get('requires_dist',[])==([GRAPH[name]+'==1'] if GRAPH[name] else []),'graph edge')
        if name=='consumer':continue  # report_guard independently checks target path and digest
        file=name+'-1-py3-none-any.whl'
        dl=item['download_info']
        url='http://'+ip+':18080/files.pythonhosted.org/'+file
        check(dl['url']==url and dl['archive_info']['hashes']=={'sha256':PINS[file]} and
              dl['archive_info'].get('hash','sha256='+PINS[file])=='sha256='+PINS[file],'pip source')
        expected[name]=dict(name=name,version='1',url=url,filename=file,sha256=PINS[file],kind='runtime')
    check(len(set(d['name'] for d in deps))==2 and {d['name']:d for d in deps}==expected,'resolved manifest')

def sidecars(proxy,*,cold=False):
    from runtime26 import cmd
    # Only names generated from the fixture constants reach this probe.
    script="""import os,sys,stat,base64,json
out={}
for key in sys.argv[1:]:
    fd=os.open('/cache/'+key+'.sha256',os.O_RDONLY|os.O_NOFOLLOW|os.O_NONBLOCK)
    with os.fdopen(fd,'rb') as f:
        info=os.fstat(fd)
        data=f.read(4097)
        if not (stat.S_ISREG(info.st_mode) and info.st_nlink==1 and
                info.st_uid==os.getuid()==65534 and 0<len(data)==info.st_size<=4096):
            raise ValueError('unsafe sidecar')
        out[key]=base64.b64encode(data).decode()
print(json.dumps(out))
"""
    check(type(cold) is bool,'sidecar mode')
    if cold:
        from cold_cache import layout
        names=list(layout())
    else:
        names=[group+'/'+file for group,file,_ in sources().values()]
    return json.loads(cmd('docker','exec','--user=65534:65534',proxy,'python','-I','-S','-B','-c',script,*names),
                      object_pairs_hook=unique)

def stream_cache(path,pin,limit,sink):
    """Caller owns an unpublished sink. Discard partial output on any exception."""
    import os,stat
    check(type(limit) is int and limit>0,'cache bound')
    directory=os.open(path.parent,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY)
    try:
        fd=os.open(path.name,os.O_NOFOLLOW|os.O_NONBLOCK|os.O_RDONLY,dir_fd=directory)
        with os.fdopen(fd,'rb',buffering=0) as source:
            start=os.fstat(fd)
            check(stat.S_ISREG(start.st_mode) and start.st_nlink==1,'cache member')
            check(0<start.st_size<=limit,'cache bound')
            digest=hashlib.sha256()
            left=start.st_size
            while left:
                chunk=source.read(min(left,65536))
                check(chunk,'cache truncated')
                digest.update(chunk)
                check(sink.write(chunk)==len(chunk),'cache sink')
                left-=len(chunk)
            current=os.stat(path.name,dir_fd=directory,follow_symlinks=False)
            def identity(st):
                return st.st_dev,st.st_ino,st.st_ctime_ns,st.st_size,st.st_nlink
            check(not source.read(1) and identity(start)==identity(os.fstat(fd))==identity(current)
                  and os.path.samestat(os.fstat(directory),path.parent.lstat()),'cache changed')
            check(digest.hexdigest()==pin,'cache identity')
            return start.st_size
    finally:
        os.close(directory)


def cache(root,metadata,logs):
    items=sources()
    check(set(metadata)=={g+'/'+f for g,f,_ in items.values()},'metadata inventory')
    result={}
    for group in ('simple','files'):
        directory=root/group
        names={f+s for g,f,_ in items.values() if g==group for s in ('','.sha256')}
        check(not directory.is_symlink() and {p.name for p in directory.iterdir()}==names,'cache inventory')
    for url,(group,file,pin) in items.items():
        key=group+'/'+file
        # Keep closed fixture JSON bounded. Larger evidence uses a separate file sink.
        dest=io.BytesIO()
        stream_cache(root/key,pin,65535,dest)
        payload=dest.getvalue()
        meta=json.loads(base64.b64decode(metadata[key],validate=True),object_pairs_hook=unique)
        check(meta==dict(sha256=pin,source_urls=[url]),'cache identity')
        check(all(sum(e['url']==url and e['bytes']==len(payload) for e in log)==1 for log in logs),'byte count')
        result[key]=base64.b64encode(payload).decode()
    event_coverage(logs)
    return dict(metadata=metadata,payloads=result)


def archive_transfers(root,dest,entries,reserve):
    """Trusted host after proxy termination. Only the returned index binds files.
    An interrupted directory is evidence, never eligible for reuse.
    """
    import os
    check(type(reserve) is int and reserve>0 and entries,'archive policy')
    dest.mkdir(mode=0o700,exist_ok=False)
    def admit(needed,count):
        fs=os.statvfs(dest)
        check(fs.f_bavail*fs.f_frsize>=reserve+needed and fs.f_favail>=count,
              'archive capacity')
    entries=list(entries)
    for group,name,pin,size in entries:
        check(group in ('simple','files') and re.fullmatch('[a-z0-9A-Z_+.%~-]+',name)
              and name not in ('.','..') and re.fullmatch('[0-9a-f]{64}',pin)
              and type(size) is int and size>0,'archive entry')
    block=os.statvfs(dest).f_frsize
    admit(sum(((e[3]+block-1)//block)*block for e in entries),len(entries))
    index={}
    for group,name,pin,size in entries:
        key=group+'/'+name
        check(key not in index,'duplicate transfer')
        file=dest/str(len(index))
        with file.open('xb') as sink:
            check(stream_cache(root/group/name,pin,size,sink)==size,'archive length')
            sink.flush()
            os.fsync(sink.fileno())
        with open(os.devnull,'wb') as discard:
            check(stream_cache(file,pin,size,discard)==size,'archive readback')
        index[key]=dict(member=file.name,sha256=pin,bytes=size)
    fd=os.open(dest,os.O_DIRECTORY|os.O_NOFOLLOW|os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)
    admit(0,0)
    return index
