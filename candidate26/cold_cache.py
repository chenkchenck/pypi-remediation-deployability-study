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
