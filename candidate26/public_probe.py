"""Approved single-file engineering diagnostic. No package installation or import."""
import base64
import hashlib
import request_window
from datetime import datetime,timezone
import json
import os
from pathlib import Path
import shutil
import sys
import tempfile
import uuid

from cell26 import execute,base,fingerprint,cmd
from rehearsal import IMAGES,extract,verify
from onefile import candidate_overlay,pinned,URL,SIZE,SHA256,valid_media,require
from proxy_contract import network_name,member,ready

CLIENT="""import http.client,hashlib,sys
ip,route,digest,length=sys.argv[1:]
for path,expected in [('/synthetic-denied',403),(route,200),(route,200)]:
    client=http.client.HTTPConnection(ip,18080,timeout=45)
    try:
        client.request('GET',path)
        reply=client.getresponse()
        body=reply.read(int(length)+1)
        if reply.status!=expected:raise ValueError(reply.status)
        h=hashlib.sha256(body).hexdigest()
        if expected==200 and (h!=digest or len(body)!=int(length)):raise ValueError('payload')
        print(reply.status,len(body),h,flush=True)
    finally:client.close()
"""
SERVER="""import pathlib,time,sys,ipaddress
sys.path.insert(0,'/src')
from stage2_framework.layer_b_proxy import main
path=pathlib.Path('/cache/address')
deadline=time.monotonic()+15
while not path.exists():
    if time.monotonic()>deadline:raise RuntimeError('no internal address')
    time.sleep(.05)
addr=ipaddress.IPv4Address(path.read_text())
if not addr.is_private:raise RuntimeError('not internal')
sys.argv=['probe','--cache-dir','/cache','--audit-log','/audit/log','--context-file','/cache/context',
          '--host',str(addr),'--port','18080']
raise SystemExit(main())
"""


def snapshot(r,root,target=None):
    name=network_name(r)
    net,=json.loads(cmd('docker','network','inspect',r['network_id']))
    peer,=json.loads(cmd('docker','inspect',r['proxy_id']))
    nid=r['network_id']
    require(net['Id']==nid and net['Name']==name and net['Internal'] is True and
            net['Driver']=='bridge' and net['Scope']=='local' and not net['EnableIPv6'],'internal network')
    ids={r['proxy_id']}
    if target is not None:
        ids.add(r['container'])
    require(set(net['Containers'])==ids,'internal membership')
    h=peer['HostConfig']
    a=peer['NetworkSettings']['Networks']
    require(set(a)=={name,'bridge'} and a[name]['NetworkID']==nid and a[name]['IPAddress']==r['proxy_ip']
            and h['NetworkMode']=='bridge' and not h['PortBindings'] and not h['PublishAllPorts'] and
            not h['Links'] and not h['ExtraHosts'] and h['CapDrop']==['ALL'] and not h['CapAdd']
            and not h['Privileged'] and 'no-new-privileges' in h['SecurityOpt'] and h['ReadonlyRootfs'] is True
            and h['IpcMode']=='none' and h['Memory']==268435456 and h['PidsLimit']==32,'sidecar confinement')
    require(peer['Id']==r['proxy_id'] and peer['Config']['User']=='65534:65534' and
            peer['Config']['Image']==r['image'] and peer['State']['Running'] is True and
            peer['Args']==['-I','-S','-B','-c',SERVER],'sidecar identity')
    env=[x.partition('=')[0] for x in peer['Config']['Env']]
    require(set(env)<={'PATH','LANG','GPG_KEY','PYTHON_VERSION','PYTHON_SHA256','PYTHON_PIP_VERSION',
                      'PYTHON_SETUPTOOLS_VERSION','PYTHON_GET_PIP_URL','PYTHON_GET_PIP_SHA256'},'unrecognized environment')
    paths={'/cache':str(root/'proxy'),'/cache/simple':str(root/'proxy/simple'),
           '/cache/files':str(root/'proxy/files'),'/audit':str(root/'audit'),'/src':r['src']}
    mounts=peer['Mounts']
    require(len(mounts)==len(paths) and {m['Destination']:m['Source'] for m in mounts}==paths and
            all(m['Type']=='bind' and m['Propagation']=='rprivate' and
                m['RW'] is (m['Destination'] not in {'/cache','/src'}) for m in mounts),'mounts')
    result=dict(internal=net['Internal'],network_id=nid,name=name,members=net['Containers'],scope=net['Scope'],
                ipv6=net['EnableIPv6'],driver=net['Driver'],proxy_id=peer['Id'],image_id=peer['Image'],
                env_names=sorted(env),user=peer['Config']['User'],attachments=a,mounts=mounts,
                controls={k:h[k] for k in ['NetworkMode','PortBindings','PublishAllPorts','Links','ExtraHosts',
                    'CapDrop','CapAdd','Privileged','SecurityOpt','ReadonlyRootfs','IpcMode','Memory','PidsLimit']})
    if target is not None:
        c=result['client']=member(target,name,nid,r['image'])
        require(c['id']==r['container'] and c['image_id']==peer['Image'] and c['host']['Dns']==['127.0.0.1']
                and not c['host']['ExtraHosts'] and c['address']!=r['proxy_ip'],'client network')
        require(target['Config']['Env']==peer['Config']['Env'] or
                set(target['Config']['Env'])==set(peer['Config']['Env'])|{'HOME=/tmp','TMPDIR=/tmp'},'client env')
    if 'cold_manifest' in r:
        from cold_sidecar import attachment
        observed=attachment(r,net,peer,target)
        require(observed==r['cold_attachment'],'cold proxy drift')
        result['cold_attachment']=observed
    return result


def review_transfers(r,events,*,metadata=False):
    asset,length,expected=pinned(metadata)
    request=json.loads(base64.b64decode(r['audit']['request.json'],validate=True),
                       object_pairs_hook=request_window.unique)
    journal=base64.b64decode(r['audit']['request_windows.jsonl'],validate=True)
    address=r['proxy_during']['client']['address']
    row=dict(events=events,execution_id=r['execution_id'],context=r['context'],
             state=r['state'],proxy_during=dict(target=dict(address=address)))
    request_window.review(journal,[row])
    require(len({e['event_id'] for e in events})==len(events),'duplicate event')
    first=events[1]
    require(first['action']=='fetched_and_cached' and first['integrity']=='fresh_verified'
            and all(e['action']=='cache_hit' and e['integrity']=='hit_verified' for e in events[2:])
            and all(e['url']==asset and e['sha256']==expected and e['bytes']==length for e in events[1:]),
            'transfer integrity')
    require(request['complete'] is True and request['url']==asset and request['sha256']==expected
            and request['size']==length and valid_media(request['content_types'])
            and request['execution_id']==r['execution_id'] and request['client']==address
            and request['context_sha256']==hashlib.sha256(request_window.canonical(r['context'])).hexdigest()
            and request['connection']==first['connection'],'upstream binding')
    opened,=[entry for entry in map(json.loads,journal.splitlines())
             if entry['connection']==first['connection'] and entry['phase']=='open']
    def micros(stamp):
        dt=datetime.fromisoformat(stamp)
        span=dt-datetime(1970,1,1,tzinfo=timezone.utc)
        return (span.days*86400+span.seconds)*1000000+span.microseconds
    require(micros(opened['utc'])<=request['started_ns']//1000<=request['finished_ns']//1000<=micros(first['utc'])
            and request['started_ns']<request['finished_ns'],'transfer time')


def quiet_parent(delta):
    return (set(delta)=={'oom','oom_kill','max'}
            and all(type(n) is int and n==0 for n in delta.values()))


def review_resources(row,cleanup):
    """Reject incomplete host evidence. A valid diagnostic still cannot certify terminal events."""
    from stage_review import review_stage
    from pipeline_export import verify_admission
    require(cleanup is True and quiet_parent(row['parent_delta']),'parent counters')
    state=row['state']
    require(type(state['ExitCode']) is int and state['ExitCode']==0 and
            state['OOMKilled'] is False and not row.get('timeout'),'client exit')
    result=review_stage(row,cleanup)
    require(result['measurement_validity']=='INCONCLUSIVE' and result['observed_exit']==0,
            'stage measurement: '+str(result.get('evidence_error',result.get('signals'))))
    result['parent_review']=verify_admission(row)
    return result


def run(src,out,version,image,*,pip_client=False,metadata=False):
    asset,length,expected=pinned(metadata)
    require(not (metadata and pip_client),"metadata client")
    uid=uuid.uuid4().hex
    context=dict(execution_id=uid,run_id=os.environ['GITHUB_RUN_ID'],target_id='synthetic-'+uid,
                 python_version=version,stage='dependency_acquisition')
    r=dict(**context,commit=os.environ['GITHUB_SHA'],attempt=os.environ['GITHUB_RUN_ATTEMPT'],src=str(src),
           image=image,synthetic=True,admission_probe=True,onefile_probe=True,production_eligible=False,
           fingerprint=fingerprint,source_url=asset,expected=expected,expected_bytes=length,
           overlay={name:hashlib.sha256((src/name).read_bytes()).hexdigest() for name in
                    ('onefile.py','stage2_framework/layer_b_proxy.py','request_window.py','cache_admission.py')})
    require(r['attempt']=='1','fresh run')
    name=network_name(r)
    from network_cell import isolated

    def assess(record):
        review_resources(record,record['cleanup'])

    with isolated(r,name,out/(version+'.json'),assess) as root:
        cache=root/'proxy'
        audit=root/'audit'
        cmd('sudo','install','-d','-m','755','-o',str(os.getuid()),cache)
        cmd('sudo','install','-d','-m','755','-o','65534','-g','65534',cache/'files',cache/'simple',audit)
        r['context']=dict(context,active=True,window_start_utc=datetime.now(timezone.utc).isoformat())
        (cache/'context').write_bytes(request_window.canonical(r['context']))
        require(not list((cache/'files').iterdir()) and not list((cache/'simple').iterdir()),'cold start')
        proxy=r['proxy_id']=cmd('docker','run','-d','--network=bridge','--user=65534:65534',
            '--read-only','--ipc=none','--cap-drop=ALL','--security-opt=no-new-privileges',
            '--pids-limit=32','--memory=256m','--memory-swap=256m','--tmpfs=/dev/mqueue:ro,nosuid,nodev,noexec,size=4096',
            '-v',str(src)+':/src:ro','-v',str(cache)+':/cache:ro',
            '-v',str(cache/'files')+':/cache/files:rw','-v',str(cache/'simple')+':/cache/simple:rw',
            '-v',str(audit)+':/audit:rw',image,'python','-I','-S','-B','-c',SERVER)
        try:
            cmd('docker','network','connect',name,proxy)
            ip=r['proxy_ip']=json.loads(cmd('docker','inspect',proxy))[0]['NetworkSettings']['Networks'][name]['IPAddress']
            r['proxy_before']=snapshot(r,root)
            (cache/'address.tmp').write_text(ip)
            (cache/'address.tmp').rename(cache/'address')
            ready(proxy)
            if pip_client:
                import pipwire
                client=pipwire.command(ip)
                r['client_mode']='pip-download-hash-v1'
            else:
                client=['python','-I','-S','-B','-c',CLIENT,ip,'/'+asset[8:],expected,str(length)]
            proc=execute(root,r,[image,*client],name,lifetime_image=image)
            proc.check_returncode()
            r['proxy_after']=snapshot(r,root)
            if pip_client:
                r['client_sha256']=pipwire.verify(proc.stdout,ip)
            buf=(cache/'files'/asset.split('/')[-1]).read_bytes()
            require(len(buf)==length and hashlib.sha256(buf).hexdigest()==expected,'cache bytes')
            r['cache_b64']=base64.b64encode(buf).decode()
            side=asset.split("/")[-1]+".sha256"
            meta=cmd('docker','exec','--user=65534:65534',proxy,'python','-I','-S','-B','-c',
                     "import pathlib;print(pathlib.Path('/cache/files/' + "+repr(side)+").read_text())")
            require(json.loads(meta)==dict(sha256=expected,source_urls=[asset]),'metadata')
            r['sidecar']=json.loads(meta)
        finally:
            try:
                r['proxy_logs']=cmd('docker','logs',proxy)
                r['audit']={str(p.relative_to(audit)):base64.b64encode(p.read_bytes()).decode()
                            for p in audit.rglob('*') if p.is_file() and not p.is_symlink()}
            finally:
                cmd('docker','rm','-f',proxy)
                require(not cmd('docker','ps','-aq','--filter','id='+proxy),'proxy removal')
                r['proxy_removed']=True
        require(set(r['audit'])=={'request.json','request_windows.jsonl','executions/'+uid+'.jsonl'},'audit set')
        events=[json.loads(l) for l in base64.b64decode(r['audit']['executions/'+uid+'.jsonl']).splitlines()]
        actions=['network_denied','fetched_and_cached','cache_hit']
        if pip_client:
            actions.append('cache_hit')
        require([e['action'] for e in events]==actions
                and all(all(e[k]==v for k,v in context.items()) for e in events),'event association')
        review_transfers(r,events,metadata=metadata)


if __name__=='__main__':
    require(sys.argv[1:] in ([],['--pip-download'],['--metadata']),'client choice')
    metadata=sys.argv[1:]==['--metadata']
    out=Path(os.environ['RUNNER_TEMP'])/('metadata' if metadata else 'onefile')
    out.mkdir()
    with tempfile.TemporaryDirectory() as d:
        release=Path(d)/'release'
        extract(release)
        verify(release)
        src=Path(d)/'src'
        shutil.copytree(release/'package/src',src)
        proxy=src/'stage2_framework/layer_b_proxy.py'
        proxy.write_text(candidate_overlay(proxy.read_text(),metadata=metadata))
        for name in ('onefile.py','request_window.py','cache_admission.py'):
            require(not (src/name).exists(),'overlay collision')
            shutil.copyfile(base/name,src/name)
        verify(release)
        for v,image in IMAGES.items():
            cmd('docker','pull','--platform','linux/amd64',image)
            run(src,out,v,image,pip_client=sys.argv[1:]==['--pip-download'],metadata=metadata)
