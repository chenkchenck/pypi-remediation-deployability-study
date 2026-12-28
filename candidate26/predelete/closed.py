"""Trusted TLS fixture in a separate network namespace with no external devices."""
import base64,json,os,re,subprocess,time
from datetime import datetime,timezone
from pathlib import Path
from contextlib import contextmanager
from snapshot import need
from offline_plan import read
import dependency_chain as chain
import proxy_contract,report_guard,request_window

PINS={'3.11': '603d9288769466f7a7d4d2885166a11ca188948f6664c2a7b7aca42ff2615fae', '3.12': 'fd29b446c7084b9a6b5d10ecd39bef82723ce94ae912596ea9101bb62bc735f3', '3.13': '08f16efd18a19ae9100fa00d200f9b496b9d3a2384a136e065c1afd68088604a'}
IP='172.30.0.2'
URL='http://'+IP+':18080'
ENV=['PIP_DISABLE_PIP_VERSION_CHECK=1','PIP_INDEX_URL='+URL+'/simple/','PIP_TRUSTED_HOST='+IP,
     'HTTP_PROXY='+URL,'HTTPS_PROXY='+URL,'NO_PROXY='+IP+',127.0.0.1,localhost']
ONLINE=('dependency_resolution','dependency_acquisition')

def load(data,image):
    need(chain.sha(data) in PINS.values(),'proxy fixture digest')
    obj=json.loads(data)
    from offline_plan import IMAGES
    need(obj['image']==image and any(image==IMAGES[v] and chain.sha(data)==pin for v,pin in PINS.items()) and list(obj['commands'])==list(ONLINE),'proxy plan')
    return obj

def isolated(facts):
    need(facts['net']!=facts['host'] and facts['net']==facts['daemon'],'outer namespace')
    need(not facts['routes'] and not facts['routes6'],'outer default route')
    need(facts['links']==['lo'],'unexpected interface')

def boundary(pid):
    def ns(p):return os.readlink('/proc/'+str(p)+'/ns/net')
    def ip(*args):return json.loads(subprocess.check_output(['ip','-j',*args],timeout=5))
    facts=dict(net=ns('self'),host=ns(1),daemon=ns(pid),routes=ip('route','show','default'),
               routes6=ip('-6','route','show','default'),links=[x['ifname'] for x in ip('link')])
    isolated(facts)
    return facts

def public_script(source,dest):
    raw=read(source)
    with dest.open('xb') as f:f.write(raw)
    dest.chmod(0o444)
    need(read(dest)==raw and dest.stat().st_mode & 0o777==0o444,'origin copy')
    return chain.sha(raw)

def prepare(root,plan,fixture):
    src=root/'src'
    for name,data in fixture['sources'].items():
        p=src/name
        p.parent.mkdir(parents=True,exist_ok=True)
        p.write_bytes(base64.b64decode(data,validate=True))
    cache=root/'proxy'
    origin=root/'origin'
    cache.mkdir()
    origin.mkdir()
    for d in (cache/'simple',cache/'files',root/'audit'):
        d.mkdir()
        os.chown(d,65534,65534)
    for name in chain.PINS:
        (origin/name).write_bytes(base64.b64decode(plan['files'][name],validate=True))
    subprocess.run(['openssl','req','-x509','-newkey','rsa:2048','-nodes','-days','1',
        '-subj','/CN=files.pythonhosted.org','-addext','subjectAltName=DNS:files.pythonhosted.org,DNS:pypi.org',
        '-keyout',origin/'key','-out',origin/'cert'],check=True,timeout=10)
    (origin/'key').chmod(0o644)

def snap(cmd,r,root,target=None):
    def inspect(*args):
        one,=json.loads(cmd(*args))
        return one
    net=inspect('network','inspect',r['network_id'])
    proxy=inspect('inspect',r['proxy_id'])
    need(proxy['Image']==r['image'] and proxy['HostConfig']['Dns']==['127.0.0.1'],'proxy isolation')
    return proxy_contract.snapshot(r,root,net,proxy,target)

@contextmanager
def bridge(cmd,base,root,image,daemon,volume,plan,fixture):
    uid=volume['execution_id']
    name='fixture26-'+uid
    proof=volume['bridge']=dict(cell=uid,name=name,before=boundary(daemon.pid),removed=False)
    prepare(root,plan,fixture)
    proof['origin_sha256']=public_script(base/'joined_origin.py',root/'origin.py')
    nid=cmd('network','create','--internal','--subnet=172.30.0.0/24','--gateway=172.30.0.1','--label=stage2='+uid,name)
    need(re.fullmatch('[0-9a-f]{64}',nid),'bridge id')
    proof['network_id']=nid
    try:
        def inspect():
            net,=json.loads(cmd('network','inspect',nid))
            need(net['Name']==name and net['Id']==nid and net['Internal'] is True and net['Driver']=='bridge'
                 and net['Labels']['stage2']==uid and net['Containers']=={} and not net['EnableIPv6'],'empty bridge')
            need(net['IPAM']['Config']==[dict(Subnet='172.30.0.0/24',Gateway='172.30.0.1')],'closed IPAM')
            return dict(inspection=net)
        proof['network_admitted']=inspect()
        mounts={'/src':'src','/origin':'origin','/cache':'proxy','/cache/files':'proxy/files',
                '/cache/simple':'proxy/simple','/audit':'audit'}
        binds=[str(root/k)+':'+dest+(':rw' if dest in ('/cache/files','/cache/simple','/audit') else ':ro')
               for dest,k in mounts.items()]+[str(root/'origin.py')+':/origin.py:ro']
        volume['proxy_id']='unconfirmed'
        peer=cmd('create','--network='+name,'--ip='+IP,'--dns=127.0.0.1','--user=65534:65534',
            '--read-only','--ipc=none','--cap-drop=ALL','--security-opt=no-new-privileges',
            '--pids-limit=32','--memory=256m','--memory-swap=256m','--cpus=1',
            '--tmpfs=/dev/mqueue:ro,nosuid,nodev,noexec,size=4096',
            '--add-host=files.pythonhosted.org:127.0.0.1','--add-host=pypi.org:127.0.0.1',
            '--env=SSL_CERT_FILE=/origin/cert',*['--volume='+v for v in binds],'-w','/src',
            image,'python','-B','/origin.py','--cache-dir','/cache','--audit-log','/audit/log','--context-file','/cache/context')
        proof['proxy_id']=volume['proxy_id']=peer
        try:
            info,=json.loads(cmd('inspect',peer))
            ref,=json.loads(cmd('image','inspect',image))
            need(info['Image']==image and info['Id']==peer and sorted(info['HostConfig']['Binds'])==sorted(binds)
                 and sorted(info['Config']['Env'])==sorted([*ref['Config']['Env'],'SSL_CERT_FILE=/origin/cert']),'proxy creation')
            cmd('start',peer)
            for _ in range(60):
                if cmd('exec',peer,'python','-ISB','-c',"print(any(x.split()[1].endswith(':46A0') and x.split()[3]=='0A' for x in list(open('/proc/net/tcp'))[1:]))")=='True':break
                time.sleep(.05)
            else:raise TimeoutError('proxy readiness')
            yield proof
        finally:
            try:proof['logs']=cmd('logs',peer)
            finally:
                cmd('rm','-f',peer)
                need(not cmd('ps','-aq','--filter','id='+peer),'proxy residual')
                volume['proxy_removed']=True
                proof['proxy_removed_at']=time.monotonic_ns()
    finally:
        proof['network_retiring']=inspect()
        cmd('network','rm',nid)
        need(not cmd('network','ls','-q','--filter','id='+nid),'bridge residual')
        proof.update(removed=True,after=boundary(daemon.pid),removed_at=time.monotonic_ns())

def begin(cmd,root,r,proof):
    uid=proof['cell']
    need(r['joined_cell']==uid and r['target_id']=='synthetic-'+uid,'proxy cell')
    r.update(proxy_id=proof['proxy_id'],proxy_ip=IP,network_id=proof['network_id'],
        isolated_tls_fixture=True,admission_probe=True)
    r['proxy_before']=snap(cmd,r,root)
    proxy_contract.pin_cell(proof,r['proxy_before'])
    r['context']=dict({k:r[k] for k in request_window.FIELDS},active=True,window_start_utc=datetime.now(timezone.utc).isoformat())
    ctx=root/'proxy/context'
    with ctx.open('xb') as f:f.write(request_window.canonical(r['context']))
    if r['stage']==ONLINE[0]:
        report_guard.before(root/'report',r)
        need(all(not any((root/'proxy'/k).iterdir()) for k in ('simple','files')),'cold cache')

def finish(cmd,root,r,proof,fixture,volume):
    r['proxy_after']=snap(cmd,r,root)
    (root/'proxy/context').unlink()
    raw=read(root/'audit/executions'/(r['execution_id']+'.jsonl'))
    r['event_log_b64']=base64.b64encode(raw).decode()
    r['events']=chain.events(raw,r)
    first=r['stage']==ONLINE[0]
    need(all(e['integrity']==('fresh_verified' if first else 'hit_verified') for e in r['events']),'integrity')
    if first:
        data=report_guard.collect(root/'report',r,fixture['target'],r['python_version'])
        volume['report_sha']=chain.sha(data)
    else:
        files={p.name:chain.sha(read(p)) for p in (root/'tmp/deps').iterdir()}
        need(files=={fixture['target']['artifact_filename']:chain.TARGET,**chain.PINS},'download inventory')
        volume['downloads']=files
    r['window_b64']=base64.b64encode(read(root/'audit/request_windows.jsonl')).decode()
    proof.setdefault('events',[]).append({k:r[k] for k in ('events','execution_id','proxy_during','context','state')})
    request_window.review(base64.b64decode(r['window_b64']),proof['events'])
    bind_cache(proof,r,cache_snapshot(root,r["events"]))

def confirm_shutdown(root,volume,records):
    """Recheck exactly the bytes acquired by the two clients after removing the writer."""
    proof=volume['bridge']
    need(volume['proxy_removed'] is proof['removed'] is True and
         proof['proxy_id']==volume['proxy_id'],'proxy still active')
    clients=[json.loads(records[k]) for k in ONLINE]
    need(clients[-1]['closed']['at']<proof['proxy_removed_at']<proof['removed_at'],'proxy removal order')
    expected={'request_windows.jsonl':clients[-1]['window_b64']}
    for stage,row in zip(ONLINE,clients):
        need(row['stage']==stage and row['proxy_id']==proof['proxy_id'] and
             row['network_id']==proof['network_id'] and row['joined_cell']==proof['cell'] and
             re.fullmatch('[0-9a-f]{32}',row['execution_id']),'proxy stage binding')
        expected['executions/'+row['execution_id']+'.jsonl']=row['event_log_b64']
    folder=root/'audit'
    need(len(expected)==3 and not folder.is_symlink() and not (folder/'executions').is_symlink()
         and {p.name for p in folder.iterdir()}=={'executions','request_windows.jsonl'}
         and {p.name for p in (folder/'executions').iterdir()}==
             {r['execution_id']+'.jsonl' for r in clients},'final audit inventory')
    actual={k:base64.b64encode(read(folder/k)).decode() for k in expected}
    need(actual==expected,'final audit drift')
    request_window.review(base64.b64decode(actual['request_windows.jsonl'],validate=True),clients)
    objects=cache_snapshot(root,clients[-1]['events'])
    need(objects==proof['cache_origin']['objects']==proof['cache_reuse']['objects'],'final cache drift')
    proof['shutdown']=dict(audit=actual,cache_sha256=chain.sha(request_window.canonical(objects)),
                           checked=time.monotonic_ns())


def promote(root,volume):
    """Copy only the two independently pinned bytes from this cell's acquisition."""
    proof=volume['bridge']
    need(volume['proxy_removed'] is proof['removed'] is True and 'shutdown' in proof and
         proof['removed_at']<proof['shutdown']['checked']<time.monotonic_ns(),'unconfirmed shutdown')
    folder=root/'offline_cache'
    need(not any(folder.iterdir()),'stale offline cache')
    need(volume['downloads']=={'consumer-1-py3-none-any.whl':chain.TARGET,**chain.PINS},'download manifest')
    need(volume['report_sha']==chain.sha(read(root/'report/pip_report.json')),'report changed')
    payloads={}
    for name,pin in chain.PINS.items():
        cached=read(root/'proxy/files'/name)
        acquired=read(root/'tmp/deps'/name)
        need(cached==acquired and chain.sha(acquired)==pin,'cache acquisition mismatch')
        payloads[name]=acquired
    for name,raw in payloads.items():
        path=folder/name
        with path.open('xb') as f:f.write(raw)
        path.chmod(0o444)
        need(read(path)==raw,'offline readback')
        volume['inputs']['offline_cache/'+name]=chain.sha(raw)
    volume['handoff']=dict(at=time.monotonic_ns(),pins=chain.PINS)

def cache_snapshot(root,events):
    """Host readback of closed synthetic cache after each request window."""
    expected=chain.sources()
    need([e['url'] for e in events]==list(expected),'cache order')
    result={}
    for group in ('simple','files'):
        folder=root/'proxy'/group
        names={name+suffix for g,name,_ in expected.values() if g==group for suffix in ('','.sha256')}
        need(not folder.is_symlink() and {p.name for p in folder.iterdir()}==names,'cache inventory')
    for e in events:
        url=e['url']
        group,name,sha=expected[url]
        path=root/'proxy'/group/name
        body=read(path)
        side=read(path.with_name(name+'.sha256'))
        need(json.loads(side,object_pairs_hook=chain.unique)==dict(sha256=sha,source_urls=[url]),'cache origin')
        need(e['filename']==name and e['sha256']==sha==chain.sha(body) and
             type(e['bytes']) is int and len(body)==e['bytes'],'cache content')
        result[url]=dict(body=base64.b64encode(body).decode(),sidecar=base64.b64encode(side).decode())
    return result

def bind_cache(proof,r,objects):
    previous=proof.get('cache_origin')
    identity={k:r[k] for k in ('target_id','run_id','attempt','commit','python_version',
                                'joined_cell','image','resource_sha256','proxy_id','network_id')}
    need(identity['joined_cell']==proof['cell'] and identity['proxy_id']==proof['proxy_id']
         and identity['network_id']==proof['network_id'],'cache scope')
    ids=[e['event_id'] for e in r['events']]
    need(len(ids)==len(set(ids))==len(chain.sources()),'cache events')
    if r['stage']==ONLINE[0]:
        need(previous is None,'cache already opened')
        proof['cache_origin']=dict(identity=identity,execution=r['execution_id'],ids=ids,objects=objects)
    else:
        need(r['stage']==ONLINE[1] and previous and 'cache_reuse' not in proof,'cache sequence')
        need(identity==previous['identity'] and r['execution_id']!=previous['execution']
             and not set(ids).intersection(previous['ids']),'cache provenance')
        need(objects==previous['objects'],'cache drift')
        proof['cache_reuse']=dict(execution=r['execution_id'],ids=ids,objects=objects)
