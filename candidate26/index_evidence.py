"""Read-only evidence check for selected PEP 691 files. No resolver or outbound access."""
import hashlib
import json
import re
from urllib.parse import unquote
from cache_admission import require,unique,verify_payload

PROJECT=re.compile(r'https://pypi\.org/simple/([a-z0-9]+(?:-[a-z0-9]+)*)/')
FILE=re.compile(r'https://files\.pythonhosted\.org/packages/[a-f0-9]{2}/[a-f0-9]{2}/[a-f0-9]{60}/((?:[a-zA-Z0-9_.+-]|%2[Bb])+)')
HASH=re.compile('[0-9a-f]{64}')

def digest(body):
    return hashlib.sha256(body).hexdigest()

def index_document(index_url,index_bytes,host_sha):
    """Caller must independently authenticate the host's raw index and request window."""
    match=PROJECT.fullmatch(index_url)
    require(match and digest(index_bytes)==host_sha,'index identity')
    doc=json.loads(index_bytes.decode('utf-8'),object_pairs_hook=unique)
    json.dumps(doc,allow_nan=False)
    require(re.fullmatch(r'1\.\d+',doc['meta']['api-version']) and
            re.sub(r'[-_.]+','-',doc['name'].lower())==match[1],'project')
    require(type(doc['files']) is list,'inventory')
    return doc

def select(index_url,index_bytes,host_sha,url):
    doc=index_document(index_url,index_bytes,host_sha)
    metadata=url.endswith('.metadata')
    base=url.removesuffix('.metadata')
    locator=FILE.fullmatch(base)
    require(locator and locator[1] not in {'.','..'},'artifact address')
    name=unquote(locator[1])
    candidates=[f for f in doc['files'] if f['url']==base or f['filename']==name]
    require(len(candidates)==1,'ambiguous or absent artifact')
    f=candidates[0]
    require(f['filename']==name and f['url']==base,'artifact identity')
    sha=f['hashes'].get('sha256')
    require(type(sha) is str and HASH.fullmatch(sha),'artifact digest')
    size=f.get('size')
    require(size is None or type(size) is int and size>0,'artifact size')
    selected=sha
    if metadata:
        proofs=[f[k] for k in ('core-metadata','dist-info-metadata') if k in f]
        require(proofs and all(type(p) is dict and p==proofs[0] for p in proofs),'metadata binding')
        selected=proofs[0].get('sha256')
        require(type(selected) is str and HASH.fullmatch(selected),'metadata digest')
        size=None
    return dict(url=url,filename=locator[1]+('.metadata' if metadata else ''),
                sha256=selected,size=size,artifact_sha256=sha,index_sha256=host_sha,
                index_url=index_url,metadata=metadata)

def check_response(index_url,index_bytes,host_sha,url,body,event):
    selected=select(index_url,index_bytes,host_sha,url)
    require(type(body) is bytes and len(body)>0 and
            type(event['bytes']) is int and event['bytes']==len(body) and
            event['action'] in ('cache_hit','fetched_and_cached') and
            all(selected[k]==event[k] for k in ('url','filename','sha256')),'receipt')
    verify_payload(body,dict(size=selected['size'] or len(body),sha256=selected['sha256']))
    return dict(selected,observed_bytes=len(body),action=event['action'],production_eligible=False)

def audit_window(identity,events,objects,host_index_hashes):
    """Check one already authenticated request window. No authority to infer completeness."""
    require(set(identity)=={'execution_id','run_id','target_id','python_version','stage'}
            and all(type(x) is str and x for x in identity.values()),'identity')
    require(events and len(objects)==len(events),'window inventory')
    indices={}
    receipts=[]
    for event in events:
        require(all(event[k]==v for k,v in identity.items()),'cross execution')
        eid=event['event_id']
        require(eid in objects and eid not in indices and
                not any(row['event_id']==eid for row in receipts),'event inventory')
        body=objects[eid]
        url=event['url']
        if PROJECT.fullmatch(url):
            require(eid in host_index_hashes and digest(body)==host_index_hashes[eid]==event['sha256']
                    and event['filename']==digest((url+'|json').encode())+'.cache'
                    and event['action'] in ('cache_hit','fetched_and_cached')
                    and type(event['bytes']) is int and event['bytes']==len(body),'index receipt')
            doc=index_document(url,body,host_index_hashes[eid])
            indices[eid]=(url,body,{f['url'] for f in doc['files']})
        else:
            base=url.removesuffix('.metadata')
            matches=[(key,u,b) for key,(u,b,urls) in indices.items() if base in urls]
            require(len(matches)==1,'index attribution')
            key,u,raw=matches[0]
            verified=check_response(u,raw,host_index_hashes[key],url,body,event)
            receipts.append(dict(verified,event_id=eid,index_event=key))
    require(set(indices)==set(host_index_hashes) and receipts,'index inventory')
    return dict(identity=identity,receipts=receipts,production_eligible=False)
