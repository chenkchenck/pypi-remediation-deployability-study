"""Private synthetic bridge owner. Separate upstream launcher must already enforce its egress contract."""
from contextlib import contextmanager
import json,re
from request_window import require,unique
from cold_host import preflight
from cold_seal import daemon
from cold_cell import run
from cold_link import PrivateLink,PROGRAM,digest
from transfer_mounts import binds
import trial,closed
import cold_source,cold_upstream

OPTION='com.docker.network.bridge.gateway_mode_ipv4'


@contextmanager
def bridge(cmd,engine,cell,log):
    require(re.fullmatch('[a-f0-9]{32}',cell) and daemon(cmd)==engine,'bridge owner')
    name='fixture26-'+cell
    log['removed']=False
    nid=cmd('network','create','--internal','--driver=bridge','--subnet=172.30.0.0/24',
            '--gateway=172.30.0.1','--opt='+OPTION+'=isolated','--label=stage2='+cell,name)
    log.update(name=name,id=nid,removed=False)
    require(re.fullmatch('[a-f0-9]{64}',nid),'network id')
    def inspect():
        require(daemon(cmd)==engine,'bridge daemon')
        net,=json.loads(cmd('network','inspect',nid),object_pairs_hook=unique)
        require(net['Id']==nid and net['Name']==name and net['Labels']['stage2']==cell,'bridge binding')
        return net
    try:
        n=log['admission']=inspect()
        require(n['Internal'] is True and n['EnableIPv6'] is False and n['Scope']=='local'
                and n['Driver']=='bridge' and n['Options'][OPTION]=='isolated' and not n['Containers']
                and n['IPAM']['Config']==[dict(Subnet='172.30.0.0/24',Gateway='172.30.0.1')],
                'bridge isolation')
        yield nid
    finally:
        require(not inspect()['Containers'],'bridge residual')
        require(cmd('network','rm',nid)==nid and daemon(cmd)==engine
                and not cmd('network','ls','-q','--filter','id='+nid),'bridge removal')
        log['removed']=True


def create_private(cmd,engine,owners,root,src,windows,schedule,nid,env):
    h=schedule.head
    name='fixture26-'+h['cell']
    mounts=binds(root,'private')+[str(src)+':/src:ro',str(root/'proxy')+':/cache:ro',
            str(root/'proxy/files')+':/cache/files:rw',str(root/'proxy/simple')+':/cache/simple:rw',
            str(root/'audit')+':/audit:rw']
    args=['-I','-S','-B','-c',PROGRAM,digest(windows.raw)]
    require(daemon(cmd)==engine,'private engine')
    cid=owners.create(cmd,engine,'--pull=never','--network='+name,'--dns=127.0.0.1','--ip=172.30.0.2',
            '--read-only','--ipc=none','--cap-drop=ALL','--security-opt=no-new-privileges',
            '--user=65534:65534','--memory=256m','--memory-swap=256m','--pids-limit=32','--cpus=1',
            *['--volume='+m for m in mounts],h['image'],'/usr/local/bin/python',*args)
    link=PrivateLink(cmd,root,src,schedule,windows,cid,nid,env)
    info=link.inspect('inspect',cid)
    state=info['State']
    require(state['Running'] is state['Paused'] is state['Restarting'] is False
            and state['Dead'] is state['OOMKilled'] is False and state['Error']==''
            and type(state['Pid']) is int and state['Pid']==0 and info['RestartCount']==0,
            'private initial state')
    link.confinement(info)
    cfg,host=info['Config'],info['HostConfig']
    require(info['Id']==cid and info['Image']==cfg['Image']==h['image']
            and info['Path']=='/usr/local/bin/python' and info['Args']==args and info['State']['Status']=='created'
            and sorted(cfg['Env'])==env and cfg['User']=='65534:65534' and host['NetworkMode']==name
            and sorted(host['Binds'])==sorted(mounts) and len(info['Mounts'])==len(mounts)
            and host['Privileged'] is False and host['ReadonlyRootfs'] is True and host['CapDrop']==['ALL']
            and not host['CapAdd'] and 'no-new-privileges' in host['SecurityOpt']
            and not host['PortBindings'] and not host['ExtraHosts'] and host['Dns']==['127.0.0.1']
            and host['Memory']==host['MemorySwap']==268435456 and host['PidsLimit']==32
            and host['NanoCpus']==1000000000 and host['IpcMode']=='none','private creation')
    require(cmd('start',cid)==cid,'private start')
    require(cmd('exec','--user=65534:65534',cid,'/usr/local/bin/python','-ISB','-c',READY,timeout=12)=='ready',
            'private listener')
    return link


READY="""import time
end=time.monotonic()+10
while time.monotonic()<end:
    with open('/proc/net/tcp') as f:
        if any(row.split()[1:4]==['02001EAC:46A0','00000000:0000','0A'] for row in list(f)[1:]):
            print('ready')
            break
    time.sleep(.05)
else: raise RuntimeError('missing listener')
"""


@contextmanager
def network_window(volume,pid):
    require('private_network' not in volume,'reused network evidence')
    trace=volume['private_network']=dict(status='incomplete',production_eligible=False)
    trace['initial']=closed.boundary(pid)
    try:
        yield trace
    finally:
        trace['final']=closed.boundary(pid)
        require(trace['initial']==trace['final'],'final namespace drift')
    require(trace.get('removed') is True and trace.get('before')==trace.get('after')==trace['initial'],
            'missing bridge closure')
    trace['status']='synthetic-closed'


def exercise(root,volume,image,child,expected,barrier,env,anchor,retained,private_pid,upstream,blobs):
    require(digest(cold_source.canonical(cold_source.manifest(blobs)))==cold_source.PIN,'source pin')
    ids,actual=preflight(trial.cmd,upstream,volume,root,image)
    require(actual==sorted(env),'inherited environment')
    @contextmanager
    def launch(schedule,owners):
        trace['before']=closed.boundary(private_pid)
        require(trace['before']==trace['initial'],'prefix namespace drift')
        src,windows=cold_source.prepare(root,schedule,blobs)
        windows.verify(schedule.doc)
        try:
            with bridge(trial.cmd,ids[0],schedule.head['cell'],trace) as nid:
                completed=False
                try:
                    cold_source.verify_tree(src,cold_source.PIN)
                    link=create_private(trial.cmd,ids[0],owners,root,src,windows,schedule,nid,actual)
                    cold_upstream.start(upstream,ids[1],owners,root,src,windows,schedule,actual)
                    cold_source.verify_tree(src,cold_source.PIN)
                    yield link
                    cold_source.verify_tree(src,cold_source.PIN)
                    completed=True
                finally:
                    try:
                        if not owners.closed:owners.cleanup()
                    finally:
                        if 'before' in volume.get('upstream',{}):
                            from cold_policy import finish
                            finish(upstream,ids[1],volume,aborting=not completed)
        finally:
            trace['after']=closed.boundary(private_pid)
            require(trace['before']==trace['after'],'namespace drift')
    from private_network_review import review
    require('network_review' not in volume,'reused network review')
    volume['network_review']=None
    with network_window(volume,private_pid) as trace:
        run(root,volume,image,child,expected,barrier,env,anchor,retained,launch)
    volume['network_review']=review(volume,{k:json.loads(v,object_pairs_hook=unique)
                                            for k,v in retained.items()},image)
