"""Second engine, trusted three-object HTTPS worker only. No client code on this engine."""
import json,os,time
from cold_seal import daemon
from cold_destinations import mappings
from cold_source import verify_tree,PIN
from isolated_transfer import read
from request_window import require,unique,canonical
from index_evidence import digest
from transfer_mounts import check,binds

PROGRAM=("import sys;sys.path.insert(0,'/src');from pathlib import Path;"
         "from isolated_transfer import supervised_upstream;"
         "p=Path('/transfer');supervised_upstream(p/'in',p/'out',p/'control',sys.argv[1])")


def inspect(cmd,engine,cid,root,src,image,env,pin,hosts,live):
    require(daemon(cmd)==engine,'upstream daemon')
    r,=json.loads(cmd('inspect',cid),object_pairs_hook=unique)
    h,c,s=r['HostConfig'],r['Config'],r['State']
    require(r['Id']==cid and r['Image']==c['Image']==image and r['RestartCount']==0
            and s['Running'] is live and s['Status']==('running' if live else 'created')
            and not s['Paused'] and not s['Restarting'] and not s['Error'],'upstream identity')
    require(type(s['Pid']) is int and (s['Pid']>1 if live else s['Pid']==0)
            and s['Dead'] is s['OOMKilled'] is False
            and (not live or (type(s['StartedAt']) is str and s['StartedAt'])),
            'upstream runtime')
    require(r['Path']=='/usr/local/bin/python' and r['Args']==['-ISB','-c',PROGRAM,pin]
            and c['User']=='65534:65534' and sorted(c['Env'])==env,'upstream command')
    require(h['Dns']==['127.0.0.1'] and h['ExtraHosts']==hosts,'pinned resolver')
    require(h['NetworkMode']=='bridge' and not h['Privileged'] and h['ReadonlyRootfs'] is True
            and h['CapDrop']==['ALL'] and h['SecurityOpt']==['no-new-privileges']
            and h['Memory']==h['MemorySwap']==268435456 and h['PidsLimit']==32
            and h['NanoCpus']==1000000000 and h['IpcMode']=='none' and h['RestartPolicy']['Name']=='no'
            and all(not h.get(k) for k in ('PidMode','CapAdd','Links','PortBindings',
                'PublishAllPorts','DnsOptions','DnsSearch','GroupAdd','Devices','DeviceRequests',
                'DeviceCgroupRules','Tmpfs','VolumesFrom','Mounts')),'upstream isolation')
    check(root,'upstream',r)
    require(len(r['Mounts'])==4 and sorted(h['Binds'])==sorted(binds(root,'upstream')+[str(src)+':/src:ro'])
            and any(m['Destination']=='/src' and m['Source']==str(src) and m['RW'] is False
                    for m in r['Mounts']),'upstream mounts')
    networks=r['NetworkSettings']['Networks']
    require(set(networks)=={'bridge'},'upstream attachment')
    if live:
        n,=json.loads(cmd('network','inspect','bridge'),object_pairs_hook=unique)
        addr=networks['bridge']
        require(n['Id']==addr['NetworkID'] and n['Driver']=='bridge' and n['Scope']=='local'
                and set(n['Containers'])=={cid} and not n['EnableIPv6'] and not addr['GlobalIPv6Address']
                and n['Containers'][cid]['EndpointID']==addr['EndpointID'] and addr['EndpointID']
                and n['Containers'][cid]['IPv4Address']==addr['IPAddress']+'/'+str(addr['IPPrefixLen']),
                'upstream endpoint')
    require(daemon(cmd)==engine,'upstream daemon changed')
    return dict(id=cid,engine=engine,image=image,networks=networks,dns=h['Dns'],hosts=h['ExtraHosts'],started=s['StartedAt'],pid=s['Pid'],
                mounts=r['Mounts'],command_sha256=digest(canonical(r['Args'])),environment_keys=[
                e.partition('=')[0] for e in env])


def start(cmd,engine,owners,root,src,windows,schedule,env):
    windows.verify(schedule.doc)
    verify_tree(src,PIN)
    require(len(owners.log)==1 and owners.log[0]['daemon']!=engine and daemon(cmd)==engine,
            'upstream owner')
    require(not any(windows.paths[1].iterdir()),'stale worker')
    image=schedule.head['image']
    pin=digest(windows.raw)
    mounts=binds(root,'upstream')+[str(src)+':/src:ro']
    resolver=getattr(cmd,'resolve_public',None)
    require(callable(resolver),'independent upstream resolver required')
    addresses=json.loads(canonical(resolver()))
    hosts=mappings(addresses)
    audit=schedule.volume['upstream']=dict(resolved=addresses,hosts=hosts)
    from cold_policy import capture
    host=schedule.volume['private_network']['before']['host']
    audit['before']=capture(cmd,engine,audit,host,'before')
    cid=owners.create(cmd,engine,'--pull=never','--network=bridge','--dns=127.0.0.1',
            *['--add-host='+host for host in hosts],'--read-only','--ipc=none','--cap-drop=ALL',
            '--security-opt=no-new-privileges','--user=65534:65534','--memory=256m','--memory-swap=256m',
            '--pids-limit=32','--cpus=1',*['--volume='+m for m in mounts],
            image,'/usr/local/bin/python','-ISB','-c',PROGRAM,pin)
    args=(cmd,engine,cid,root,src,image,env,pin,hosts)
    audit['created']=inspect(*args,False)
    require(capture(cmd,engine,audit,host,'prestart')==audit['before'],'prestart firewall drift')
    require(cmd('start',cid)==cid,'upstream start')
    limit=time.monotonic()+12
    while not os.path.lexists(windows.paths[1]/'worker'):
        require(time.monotonic()<limit,'worker readiness')
        time.sleep(.05)
    require(read(windows.paths[1],'worker',64)==pin.encode(),'worker manifest')
    audit['live']=inspect(*args,True)
    audit['running']=capture(cmd,engine,audit,host,'running',cid)
    require(audit['running']==audit['before'] and audit['running']['network']==
            audit['live']['networks']['bridge']['NetworkID'],'live firewall drift')
