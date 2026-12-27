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
    return _window(identity,events,objects,host_index_hashes,{})

def _window(identity,events,objects,host_index_hashes,prior):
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
            current={u for u,_,_ in indices.values()}
            matches.extend((key,u,b) for u,(key,b,urls,_) in prior.items()
                           if u not in current and base in urls)
            require(len(matches)==1,'index attribution')
            key,u,raw=matches[0]
            verified=check_response(u,raw,host_index_hashes[key] if key in indices else prior[u][3],url,body,event)
            receipts.append(dict(verified,event_id=eid,index_event=key))
    require(set(indices)==set(host_index_hashes) and receipts,'index inventory')
    prior.update({u:(key,b,urls,host_index_hashes[key]) for key,(u,b,urls) in indices.items()})
    return dict(identity=identity,receipts=receipts,production_eligible=False)

def audit_pair(identities,windows):
    """Bounded cold-cache evidence only. No serving or resolving dependencies."""
    require(len(identities)==len(windows)==2,'pair inventory')
    first,last=identities
    require(first['stage']=='dependency_resolution' and last['stage']=='dependency_acquisition'
            and first['execution_id']!=last['execution_id'] and
            all(first[k]==last[k] for k in ('run_id','target_id','python_version')),'pair identity')
    seen=set()
    cache={}
    indices={}
    reviews=[]
    for identity,(events,objects,hashes) in zip(identities,windows):
        for e in events:
            eid=e['event_id']
            require(eid not in seen,'event replay')
            seen.add(eid)
            url=e['url']
            key=(url,e['sha256'],e['bytes'])
            if e['action']=='cache_hit':
                require(cache.get(e['filename'])==key,'unproven hit')
            else:
                require(e['action']=='fetched_and_cached' and e['filename'] not in cache,'cache overwrite')
                cache[e['filename']]=key
        reviews.append(_window(identity,events,objects,hashes,indices))
    return reviews


def _embedded_metadata(wheel, filename, sidecar):
    """Read just the selected metadata member. Never extract or import the wheel."""
    from io import BytesIO
    from stat import S_IFMT, S_IFREG
    from zipfile import ZipFile, BadZipFile, ZIP_DEFLATED, ZIP_STORED
    # Only the selected wheel may establish the identity of its PEP 658 sidecar.
    prefix=unquote(filename).split('-')
    require(filename.endswith('.whl') and len(prefix) in (5,6),'wheel filename')
    member='-'.join(prefix[:2])+'.dist-info/METADATA'
    try:
        with ZipFile(BytesIO(wheel)) as archive:
            entries=[i for i in archive.infolist() if i.filename.endswith('.dist-info/METADATA')]
            require(len(entries)==1 and entries[0].filename==entries[0].orig_filename==member,
                    'metadata member')
            item=entries[0]
            require(S_IFMT(item.external_attr>>16) in (0,S_IFREG) and not item.flag_bits&1
                    and item.compress_type in (ZIP_STORED,ZIP_DEFLATED),'metadata type')
            if sidecar is None:
                # Bound host memory for untrusted compressed metadata. A limit
                # breach blocks evidence review, never counts as package failure.
                require(0 < item.file_size <= 16*1024*1024,'metadata review limit')
                with archive.open(item) as stream:
                    data=stream.read(item.file_size+1)
                require(len(data)==item.file_size,'metadata size')
                return data
            require(item.file_size==len(sidecar)>0,'metadata size')
            with archive.open(item) as stream:
                require(stream.read(len(sidecar)+1)==sidecar,'sidecar differs from embedded metadata')
            return sidecar
    except BadZipFile as exc:
        raise ValueError('invalid wheel archive') from exc


def audit_selection(identities,windows,*,report_bytes,target,proxy_url,offline_hashes,
                    resolved_dependencies):
    """Reconcile successful cold-cache PEP 691 windows with the actual pip selection.

    Host authentication, live network policy, report directory integrity and cell
    binding are separate preconditions. Missing proof blocks this evidence check.
    A resolver failure is not a successful empty selection and must not enter here.
    """
    from ipaddress import IPv4Address,IPv4Network
    import report_guard
    endpoint=re.fullmatch(r'http://([0-9.]+):18080',proxy_url)
    require(endpoint and any(IPv4Address(endpoint[1]) in IPv4Network(block)
            for block in ('10.0.0.0/8','172.16.0.0/12','192.168.0.0/16')),'proxy origin')
    audits=audit_pair(identities,windows)
    require(target['target_id']==identities[0]['target_id'],'report target')
    report_guard.decode(report_bytes,target,identities[0]['python_version'])
    return _selection_bytes(report_bytes,proxy_url,offline_hashes,resolved_dependencies,audits,windows)


def _selection_bytes(report_bytes,proxy_url,offline_hashes,resolved_dependencies,audits,windows):
    """Byte comparison only. Never validates report origin or grants admission."""
    from email.parser import BytesHeaderParser
    doc=json.loads(report_bytes.decode("utf-8"),object_pairs_hook=unique)
    by_url={}
    inventory={}
    for phase,(audit,(_,objects,_)) in enumerate(zip(audits,windows)):
        for event in audit['receipts']:
            url=event['url']
            payload=objects[event['event_id']]
            prior=by_url.setdefault(url,(payload,event,set()))
            require(prior[0]==payload and prior[1]['index_url']==event['index_url'],'artifact drift')
            prior[2].add(phase)
            if not event['metadata']:
                inventory[event['filename']]=event['sha256']
    chosen=[]
    projects=set()
    for item in doc['install']:
        if item['requested']:
            continue
        name=item['metadata']['name']
        version=item['metadata']['version']
        project=re.sub('[-_.]+','-',name.lower())
        require(project not in projects and version,'duplicate or incomplete selection')
        projects.add(project)
        dl=item['download_info']
        prefix=proxy_url+'/files.pythonhosted.org/'
        require(dl['url'].startswith(prefix),'report proxy')
        url='https://files.pythonhosted.org/'+dl['url'][len(prefix):]
        require(url in by_url and not url.endswith('.metadata') and 1 in by_url[url][2],
                'missing selected acquisition')
        body,receipt,phases=by_url[url]
        expected_index='https://pypi.org/simple/'+project+'/'
        require(receipt['index_url']==expected_index,'selected project')
        sha=receipt['sha256']
        archive=dl['archive_info']
        require(archive['hashes']['sha256']==sha and archive.get('hash','sha256='+sha)=='sha256='+sha,
                'report artifact digest')
        side=by_url.get(url+'.metadata')
        require(0 in phases or (side is not None and 0 in side[2]),'missing resolution evidence')
        if side is not None:
            require(side[1]['index_url']==expected_index and side[1]['artifact_sha256']==sha,
                    'sidecar source')
        if side is not None or receipt['filename'].endswith('.whl'):
            metadata=_embedded_metadata(body,receipt['filename'],None if side is None else side[0])
            header=BytesHeaderParser().parsebytes(metadata)
            require(header.get_all('Name')==[name] and header.get_all('Version')==[version],
                    'report metadata')
        chosen.append(dict(name=name,version=version,url=dl['url'],filename=receipt['filename'],
                           sha256=sha,kind='runtime'))
    require(chosen and chosen==resolved_dependencies,'resolved manifest')
    # Preserve unselected backtracking transfers; they are not selected dependencies.
    require(inventory==offline_hashes,'offline inventory')
    return dict(selected=chosen,receipts=audits,report_sha256=digest(report_bytes),
                production_eligible=False)


def audit_cached_selection(identities, windows, *, before, after, **selection):
    """Bind host snapshots from the joined runner to successful cold transfers.

    Caller authenticates capture and stage ordering. No production authority.
    """
    result=audit_selection(identities, windows, **selection)
    return dict(result,verified_cache_entries=check_snapshot(windows,before,after))


def check_snapshot(windows,before,after):
    """Only compare captured bytes; caller must separately authenticate windows."""
    import base64
    expected={}
    for events,objects,_ in windows:
        for e in events:
            if e['action']=='fetched_and_cached':
                group='simple' if PROJECT.fullmatch(e['url']) else 'files'
                key=group+'/'+e['filename']
                expected[key]=(e['url'],e['sha256'],objects[e['event_id']])
    require(type(before) is dict and set(before)=={'metadata','payloads'},'cache snapshot')
    require(type(after) is dict and before==after,'offline cache drift')
    for section in before.values():
        require(type(section) is dict and section.keys()==expected.keys(),'cache snapshot inventory')
    for key,(url,pin,body) in expected.items():
        payload=before['payloads'][key]
        source=before['metadata'][key]
        require(type(payload) is str and type(source) is str,'cache encoding')
        require(base64.b64decode(payload,validate=True)==body,'cache body mismatch')
        meta=json.loads(base64.b64decode(source,validate=True),object_pairs_hook=unique)
        require(meta==dict(sha256=pin,source_urls=[url]),'cache provenance mismatch')
    return len(expected)
