"""Consistency checks only. TLS logs do not establish independent authority."""
import ipaddress,json,re
from cold_control import INDEX,CLIENTS,transfer_phase
from cold_target import NAME,build
from index_evidence import audit_pair,_selection_bytes,digest
from onefile import pinned
from request_window import canonical,require,unique


def peer_record(peer,url):
    require(set(peer)=={'url','tls','addresses','selected','cert_sha256'}
            and peer['url']==url and peer['tls'] in ('TLSv1.2','TLSv1.3')
            and re.fullmatch('[a-f0-9]{64}',peer['cert_sha256']),'TLS evidence')
    hosts=peer['addresses']
    require(type(hosts) is list and hosts and hosts==sorted(set(hosts))
            and hosts[0]==peer['selected'],'DNS evidence')
    for host in hosts:
        ip=ipaddress.IPv4Address(host)
        require(str(ip)==host and ip.is_global and not ip.is_reserved and not ip.is_multicast,
                'private peer')


def check_client(doc,version):
    full,pip,_=CLIENTS[version]
    env=doc['environment']
    require(doc['pip_version']==pip and env['python_version']==version and
            env['python_full_version']==env['implementation_version']==full,'cold client version')


def check_objects(rows,bindings,read):
    windows=[]
    seen={}
    expected=set()
    for phase,(row,identity) in enumerate(zip(rows,bindings,strict=True)):
        ctx=row['context']
        require(ctx['active'] is True and all(ctx[k]==v for k,v in identity.items()),'context binding')
        objects,hashes={},{}
        for e in row['events']:
            url=e['url']
            if e['action']=='fetched_and_cached':
                require(e['integrity']=='fresh_verified' and url not in seen,'fresh transfer')
                require(transfer_phase(identity['python_version'],len(seen))==phase,'cold transfer phase')
                prefix='audit/cold/'+e['connection']
                expected.update(prefix+suffix for suffix in ('.tls','.json','.body'))
                window=dict(connection=e['connection'],execution_id=identity['execution_id'],
                            client=row['proxy_during']['target']['address'],context_sha256=digest(canonical(ctx)))
                tls=json.loads(read(prefix+'.tls'),object_pairs_hook=unique)
                require(tls['window']==window and tls['context']==ctx,'TLS window')
                peer_record(tls['peer'],url)
                body=read(prefix+'.body')
                receipt=dict(identity={**identity,**window},url=url,sha256=digest(body),bytes=len(body))
                require(read(prefix+'.json')==canonical(receipt),'body receipt')
                seen[url]=body
            else:
                require(e['action']=='cache_hit' and e['integrity']=='hit_verified'
                        and url in seen,'cache provenance')
            objects[e['event_id']]=seen[url]
            if url==INDEX:hashes[e['event_id']]=digest(seen[url])
        windows.append((row['events'],objects,hashes))
    require(list(seen)==[INDEX,pinned(True)[0],pinned(False)[0]],'cold inventory')
    audits=audit_pair(bindings,windows)
    return expected,windows,audits,seen


def verify_report(raw,proxy_ip,version,windows,audits):
    doc=json.loads(raw,object_pairs_hook=unique)
    json.dumps(doc,allow_nan=False)
    check_client(doc,version)
    env=doc['environment']
    require(doc['version']=='1' and doc['pip_version'] and env['python_version']==version
            and env['platform_machine']=='x86_64' and env['platform_system']=='Linux'
            and env['implementation_name']=='cpython','control platform')
    require(len(doc['install'])==2 and all(type(i['requested']) is bool for i in doc['install'])
            and sum(i['requested'] for i in doc['install'])==1,'control selection')
    target=next(i for i in doc['install'] if i['requested'])
    meta=target['metadata']
    require(target['is_direct'] is True and meta['name']=='consumer' and meta['version']=='1'
            and meta['requires_dist']==['packaging==24.2'],'control target')
    dl=target['download_info']
    pin=digest(build())
    require(dl['url']=='file:///mnt/cache/'+NAME and dl['archive_info']['hashes']['sha256']==pin
            and dl['archive_info'].get('hash','sha256='+pin)=='sha256='+pin,'control artifact')
    proxy='http://'+proxy_ip+':18080'
    url,_,sha=pinned(False)
    filename=url.split('/')[-1]
    from cold_parser import parse
    deps=parse(raw,proxy_ip)
    return _selection_bytes(raw,proxy,{filename:sha},deps,audits,windows)
