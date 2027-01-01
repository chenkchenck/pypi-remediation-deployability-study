"""One disposable hosted synthetic transport check. Never run on a shared host."""
import base64,json,os,re,signal,subprocess,sys,tempfile,time,uuid,zlib
from pathlib import Path
HERE=Path(__file__).resolve().parent
sys.path[:0]=[str(HERE),str(HERE.parent)]
from cold_destinations import mappings,resolve_public,check_peers
from cold_policy import TABLE,validate
from cold_schedule import CONFIG
from cold_control import INDEX,MEDIA
from onefile import pinned,valid_media
from request_window import require,canonical,unique
from index_evidence import digest,select,_embedded_metadata

WORKER="""
import sys,os,json,base64,time
sys.path.insert(0,'/probe')
from cold_control import collect,restricted_transport,INDEX,MEDIA
from index_evidence import digest
from pathlib import Path
end=time.monotonic()+35
while not Path('/probe/release').exists():
    if time.monotonic()>end:raise TimeoutError('admission')
    time.sleep(.1)
peers=[]
get=restricted_transport(peers.append)
try:
    with get(INDEX+'unexpected',MEDIA):raise AssertionError('unexpected route')
except ValueError as exc:
    if str(exc)!='control route' or peers:raise
print('ROUTE_REJECTED',flush=True)
from contextlib import contextmanager
headers=[]
@contextmanager
def captured(url,media):
    with get(url,media) as response:
        headers.append(response.headers.get_all('Content-Type'))
        yield response
def save(url,body):
    print(json.dumps(dict(url=url,peer=peers[-1],content_types=headers[-1],data=base64.b64encode(body).decode())),flush=True)
    return digest(body)
print(json.dumps(collect(captured,save,index_limit=1000000)),flush=True)
"""

def emit(kind,data):
    print('BOUNDARY '+canonical(dict(kind=kind,at=time.monotonic_ns(),data=data)).decode(),flush=True)

def archive(label,raw):
    payload=base64.b64encode(zlib.compress(raw)).decode()
    chunks=[payload[i:i+4000] for i in range(0,len(payload),4000)]
    emit('archive',dict(name=label,sha256=digest(raw),chunks=len(chunks)))
    for i,part in enumerate(chunks):print('BLOCK',label,i,part,flush=True)

def cmd(*args,timeout=12,data=None):
    return subprocess.check_output(args,input=data,timeout=timeout).decode().strip()

def docker(*args,timeout=12):
    return cmd('/usr/bin/docker',*args,timeout=timeout)

def nft(*args,data=None):
    return cmd('sudo','-n','/usr/sbin/nft',*args,data=data)

def spec(addresses):
    lines=['create table inet '+TABLE]
    for hook in ('input','forward'):
        prefix='inet '+TABLE+' '+hook
        lines.append('add chain '+prefix+' { type filter hook '+hook+' priority -10; policy accept; }')
        start='add rule '+prefix+' iifname "docker0" '
        if hook=='forward':
            for ip in sorted({v.split(':')[1] for v in mappings(addresses)}):
                lines.append(start+'ip daddr '+ip+' tcp dport 443 accept')
        lines.append(start+'drop')
    return ('\n'.join(lines)+'\n').encode()

def observe():
    return dict(namespace=os.readlink('/proc/self/ns/net'),
                table=json.loads(nft('-j','-n','list','table','inet',TABLE),object_pairs_hook=unique))

def bridge(expected):
    n,=json.loads(docker('network','inspect','bridge'))
    require(n['Name']=='bridge' and n['Driver']=='bridge' and n['Options']['com.docker.network.bridge.name']=='docker0'
            and n['EnableIPv6'] is False and set(n['Containers'])==set(expected),'bridge ownership')
    return n

def verify(raw,addresses):
    rows=raw.decode().splitlines()
    require(len(rows)==5 and rows[0]=='ROUTE_REJECTED','route control')
    objects=[json.loads(x,object_pairs_hook=unique) for x in rows[1:]]
    report=objects.pop()
    check_peers(addresses,[(None,None,o['peer'],None) for o in objects])
    require([o['url'] for o in objects]==[INDEX,pinned(True)[0],pinned(False)[0]],'requested URLs')
    bodies=[base64.b64decode(o['data'],validate=True) for o in objects]
    index,metadata,wheel=bodies
    entries=[]
    require(objects[0]['content_types']==[MEDIA],'index media')
    for flag,body,row in [(True,metadata,objects[1]),(False,wheel,objects[2])]:
        url,size,pin=pinned(flag)
        selected=select(INDEX,index,digest(index),url)
        require(len(body)==size and digest(body)==selected['sha256']==pin,'body')
        require(valid_media(row['content_types']),'body media')
        selected['content_types']=row['content_types']
        entries.append(selected)
    _embedded_metadata(wheel,entries[1]['filename'],metadata)
    require(report==dict(index_sha256=digest(index),objects=entries,synthetic=True,production_eligible=False),'report')
    return [digest(b) for b in bodies]

def trial(version,image,addresses,snapshot,net):
    hosts=mappings(addresses)
    name='restricted-'+uuid.uuid4().hex
    with tempfile.TemporaryDirectory() as folder:
        root=Path(folder)
        root.chmod(0o755)
        for module in ('cold_control','onefile','index_evidence','cache_admission'):
            path=root/(module+'.py')
            path.write_bytes((HERE.parent/path.name).read_bytes())
            path.chmod(0o444)
        cid=docker('create','--name='+name,'--pull=never','--network=bridge','--dns=127.0.0.1',
                   *['--add-host='+v for v in hosts],'--read-only','--ipc=none','--cap-drop=ALL',
                   '--security-opt=no-new-privileges','--user=65534:65534','--memory=256m','--memory-swap=256m',
                   '--pids-limit=32','--cpus=1','--volume='+folder+':/probe:ro',image,
                   '/usr/local/bin/python','-ISB','-c',WORKER)
        require(re.fullmatch('[0-9a-f]{64}',cid),'container ID')
        def inspect(live):
            r,=json.loads(docker('inspect',cid))
            h,c,s=r['HostConfig'],r['Config'],r['State']
            mount,=r['Mounts']
            require(r['Id']==cid and r['Image']==image and c['User']=='65534:65534' and
                    sorted(c['Env'])==sorted(json.loads(docker('image','inspect',image))[0]['Config']['Env']) and
                    r['Path']=='/usr/local/bin/python' and r['Args']==['-ISB','-c',WORKER] and
                    h['NetworkMode']=='bridge' and not h['Privileged'] and h['ReadonlyRootfs'] is True and
                    h['CapDrop']==['ALL'] and h['SecurityOpt']==['no-new-privileges'] and
                    h['Dns']==['127.0.0.1'] and h['ExtraHosts']==hosts and h['IpcMode']=='none' and
                    h['Memory']==h['MemorySwap']==268435456 and h['NanoCpus']==10**9 and h['PidsLimit']==32
                    and h['RestartPolicy']['Name']=='no' and not any(h.get(k) for k in
                    ('PidMode','CapAdd','Devices','DeviceRequests','Tmpfs','VolumesFrom','PortBindings','PublishAllPorts'))
                    and mount['RW'] is False and mount['Source']==folder and mount['Destination']=='/probe'
                    and s['Running'] is live and s['Status']==('running' if live else 'created')
                    and not s['OOMKilled'] and r['RestartCount']==0,'confinement')
            if live:
                n=bridge([cid])
                a=r['NetworkSettings']['Networks']['bridge']
                require(n['Id']==net==a['NetworkID'] and a['EndpointID']==n['Containers'][cid]['EndpointID']
                        and a['IPAddress']+'/'+str(a['IPPrefixLen'])==n['Containers'][cid]['IPv4Address'],'attachment')
            require(observe()==snapshot,'policy drift')
            archive(version+('-live' if live else '-created'),canonical(r))
        try:
            inspect(False)
            require(docker('start',cid)==cid,'start')
            inspect(True)
            (root/'release').touch()
            code=docker('wait',cid,timeout=110)
            raw=docker('logs',cid).encode()
            archive(version,raw)
            state=json.loads(docker('inspect',cid))[0]['State']
            emit('exit',dict(version=version,id=cid,state=state))
            require(code=='0' and state['ExitCode']==0 and state['Status']=='exited' and not state['OOMKilled']
                    and not state['Error'] and observe()==snapshot,'transfer')
            emit('verified',dict(version=version,id=cid,sha256=verify(raw,addresses)))
        finally:
            require(docker('rm','-f',cid)==cid and cid not in docker('ps','-aq','--no-trunc').splitlines(),'residual')
            require(bridge([])['Id']==net,'bridge drift')
            emit('removed',cid)

def main():
    require(os.environ.get('S2_DISPOSABLE_HOST')=='github-hosted' and os.environ['GITHUB_RUN_ATTEMPT']=='1'
            and os.environ['GITHUB_REPOSITORY']=='chenkchenck/pypi-remediation-deployability-study'
            and os.environ['GITHUB_REF']=='refs/heads/stage2-terminal-evidence-rc6'
            and os.environ['GITHUB_EVENT_NAME']=='push' and os.geteuid()!=0,'runner')
    net=bridge([])['Id']
    require(not docker('ps','-aq'),'exclusive engine')
    for v,ref in json.loads((HERE.parents[1]/'audit25/images.json').read_bytes()).items():
        docker('pull','--platform=linux/amd64',ref,timeout=90)
        r,=json.loads(docker('image','inspect',ref))
        require(r['Id']==CONFIG[v] and r['Os']=='linux' and r['Architecture']=='amd64','image')
    addresses=resolve_public()
    rules=spec(addresses)
    emit('start',dict(commit=os.environ['GITHUB_SHA'],run=os.environ['GITHUB_RUN_ID'],attempt=1,
                      addresses=addresses,spec=rules.decode(),network=net,synthetic=True,production_eligible=False))
    require(not docker('ps','-aq') and bridge([])['Id']==net,'exclusive engine')
    nft('-f','-',data=rules)
    snapshot=observe()
    try:
        emit('installed',snapshot)
        host=cmd('sudo','-n','/usr/bin/readlink','/proc/1/ns/net')
        emit('host',host)
        validate(snapshot,addresses,host)
        for v,image in CONFIG.items():trial(v,image,addresses,snapshot,net)
    finally:
        require(not docker('ps','-aq') and bridge([])['Id']==net and observe()==snapshot,'quarantine')
        table,=[o['table'] for o in snapshot['table']['nftables'] if 'table' in o]
        require(table['name']==TABLE and table['family']=='inet' and type(table['handle']) is int,'table identity')
        nft('delete','table','inet','handle',str(table['handle']))
        tables=json.loads(nft('-j','list','tables'))['nftables']
        require(not any(x.get('table',{}).get('name')==TABLE for x in tables),'residual table')
        emit('cleaned',table)
if __name__=='__main__':
    def halt(*_):raise InterruptedError('cancelled')
    signal.signal(signal.SIGTERM,halt)
    main()
