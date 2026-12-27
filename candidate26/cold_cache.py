"""Host-side cache handoff for the three-object synthetic control only."""
import base64
import json
import stat
PROXY_UID=65534

from cold_control import INDEX
from index_evidence import digest
from onefile import pinned
from request_window import require,unique


def layout():
    out={'simple/'+digest((INDEX+'|json').encode())+'.cache':INDEX}
    for metadata in (True,False):
        url=pinned(metadata)[0]
        out['files/'+url.split('/')[-1]]=url
    return out


def inventory(root):
    """Bracket the private sidecar read and proxy removal with host identities."""
    result={}
    keys=layout()
    for group in ('simple','files'):
        folder=root/group
        require(stat.S_ISDIR(folder.lstat().st_mode),'cache directory')
        names={key for key in keys if key.startswith(group+'/')}
        require({group+'/'+p.name for p in folder.iterdir()}==names|{k+'.sha256' for k in names},
                'cache inventory')
        for name in sorted(names):
            for suffix,mode,limit in (('',0o644,1000000),('.sha256',0o600,4096)):
                s=(root/(name+suffix)).lstat()
                require(stat.S_ISREG(s.st_mode) and stat.S_IMODE(s.st_mode)==mode and
                        s.st_nlink==1 and s.st_uid==PROXY_UID and 0<s.st_size<=limit,'cache member')
                result[name+suffix]=[s.st_dev,s.st_ino,s.st_ctime_ns,s.st_size]
    return result


def after_stop(root,before):
    require(inventory(root)==before,'cache changed')
    result={}
    for key in layout():
        raw=(root/key).read_bytes()
        require(len(raw)==before[key][3],'cache length')
        result[key]=base64.b64encode(raw).decode()
    require(inventory(root)==before,'cache changed')
    return result


def review(payloads,metadata,objects):
    keys=layout()
    require(set(payloads)==set(metadata)==set(keys) and set(objects)==set(keys.values()),
            'cache evidence inventory')
    summary={}
    for key,url in keys.items():
        raw=base64.b64decode(payloads[key],validate=True)
        require(raw==objects[url],'cache body mismatch')
        side=base64.b64decode(metadata[key],validate=True)
        require(0<len(side)<=4096,'cache metadata length')
        meta=json.loads(side.decode('utf8'),object_pairs_hook=unique)
        require(meta==dict(source_urls=[url],sha256=digest(raw)),'cache source mismatch')
        summary[key]=dict(source=url,sha256=digest(raw),bytes=len(raw),sidecar_sha256=digest(side))
    return summary


def offline_material(cell):
    """Reconcile captured client bytes with the frozen selection and stopped proxy."""
    url,size,pin=pinned(False)
    filename=url.rsplit('/',1)[1]
    key='files/'+filename
    require(cell['proxy_removed'] is True and cell['synthetic'] is True
            and cell['production_eligible'] is False,'offline scope')
    resolution,acquisition=cell['records']
    selected=cell['review']['selected']
    require(selected==resolution['frozen_dependencies'] and len(selected)==1
            and selected[0]['filename']==filename and selected[0]['sha256']==pin,
            'offline selection')
    cache=cell['cache_review'][key]
    require(cache['source']==url and cache['sha256']==pin and cache['bytes']==size,
            'offline cache source')
    raw=base64.b64decode(cell['evidence']['report/downloads/'+filename],validate=True)
    require(len(raw)==size and digest(raw)==pin and
            raw==base64.b64decode(cell['cache_payloads'][key],validate=True),'offline bytes')
    ids=[]
    for row,stage in zip((resolution,acquisition),('dependency_resolution','dependency_acquisition')):
        require(row['stage']==stage and row['removed'] is True and row['anchor_removed'] is True
                and row['execution_id'] not in ids,'offline stage')
        ids.append(row['execution_id'])
    receipt={k:cell[k] for k in ('cell_id','commit','run_id','attempt','image','fingerprint')}
    receipt.update(synthetic=True,production_eligible=False,executions=ids,
                   report_sha256=resolution['report_sha256'],files={filename:pin},bytes=size,
                   source=url,sidecar_sha256=cache['sidecar_sha256'])
    return receipt,raw


def stage_offline(directory,cell):
    """Host only, on the same quota volume. Never expose the proxy tree to the installer."""
    import os
    receipt,raw=offline_material(cell)
    require(directory.resolve(strict=True)==directory and directory.stat().st_uid==os.getuid()
            and stat.S_IMODE(directory.stat().st_mode)==0o755 and not any(directory.iterdir()),
            'offline directory')
    filename,=receipt['files']
    path=directory/filename
    with path.open('xb') as f:
        f.write(raw)
        f.flush()
        os.fchmod(f.fileno(),0o444)
    directory.chmod(0o555)
    verify_offline(directory,receipt)
    return receipt


def verify_offline(directory,receipt):
    import os
    url,size,pin=pinned(False)
    name=url.rsplit('/',1)[1]
    path=directory/name
    require(directory.resolve(strict=True)==directory and directory.stat().st_uid==os.getuid()
            and stat.S_IMODE(directory.stat().st_mode)==0o555 and list(directory.iterdir())==[path]
            and receipt['files']=={name:pin},'offline inventory')
    info=path.lstat()
    require(stat.S_ISREG(info.st_mode) and info.st_uid==os.getuid() and info.st_nlink==1
            and stat.S_IMODE(info.st_mode)==0o444 and info.st_size==size
            and digest(path.read_bytes())==pin,'offline identity')
