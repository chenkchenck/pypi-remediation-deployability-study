"""Read-only upstream-host admission. No firewall changes or production authority."""
import json,os,subprocess
from request_window import canonical,require,unique
from cold_destinations import mappings
from cold_seal import daemon

TABLE='stage2_egress'
BRIDGE='com.docker.network.bridge.name'


def read_policy():
    """For an owner-controlled reader already in the upstream host network namespace."""
    ns=os.readlink('/proc/self/ns/net')
    raw=subprocess.check_output(['/usr/sbin/nft','-j','-n','list','table','inet',TABLE],
                                env={'LC_ALL':'C','PATH':'/usr/sbin:/usr/bin'},timeout=5)
    require(len(raw)<=65536 and ns==os.readlink('/proc/self/ns/net'),'policy source')
    return dict(namespace=ns,table=json.loads(raw,object_pairs_hook=unique))


def match(left,right):
    return {'match':dict(op='==',left=left,right=right)}


def validate(report,addresses,host):
    require(report['namespace']==host,'wrong firewall namespace')
    obj=report['table']['nftables']
    require(type(obj) is list and len(obj)>1 and set(obj[0])=={'metainfo'},'policy inventory')
    table=False
    chains={}
    rules={'input':[],'forward':[]}
    for item in obj[1:]:
        require(len(item)==1,'policy object')
        kind,data=next(iter(item.items()))
        require(data['family']=='inet' and type(data['handle']) is int and data['handle']>0,
                'policy identity')
        fields={k:v for k,v in data.items() if k not in ('family','handle')}
        if kind=='table':
            require(not table and fields==dict(name=TABLE),'policy table')
            table=True
        elif kind=='chain':
            name=data['name']
            require(name in rules and name not in chains and canonical(fields)==canonical(
                dict(table=TABLE,name=name,type='filter',hook=name,prio=-10,policy='accept')),'policy hook')
            chains[name]=True
        else:
            require(kind=='rule' and fields.get('chain') in rules and fields.get('table')==TABLE
                    and set(fields)=={'chain','table','expr'},'policy rule')
            rules[fields['chain']].append(fields['expr'])
    require(table and set(chains)==set(rules),'policy coverage')
    interface=match({'meta':{'key':'iifname'}},'docker0')
    deny=[interface,{'drop':None}]
    allowed=[]
    for ip in sorted({s.split(':')[1] for s in mappings(addresses)}):
        allowed.append([interface,match({'payload':{'protocol':'ip','field':'daddr'}},ip),
                        match({'payload':{'protocol':'tcp','field':'dport'}},443),{'accept':None}])
    require(canonical(rules)==canonical(dict(input=[deny],forward=allowed+[deny])),'egress boundary')


def endpoint(live,cid,network):
    """Bind Docker's container view to the independent bridge inspection."""
    addr=live['networks']['bridge']
    require(live['id']==cid and set(live['networks'])=={'bridge'} and addr['NetworkID']==network
            and type(addr['EndpointID']) is str and addr['EndpointID']
            and type(addr['IPAddress']) is str and addr['IPAddress']
            and addr['GlobalIPv6Address']=='' and type(addr['IPPrefixLen']) is int
            and 0<addr['IPPrefixLen']<=32,'bridge endpoint drift')
    return dict(EndpointID=addr['EndpointID'],
                IPv4Address=addr['IPAddress']+'/'+str(addr['IPPrefixLen']),IPv6Address='')


def capture(cmd,engine,audit,host,phase,active=None):
    log=audit.setdefault('policy_observations',[])
    sample=dict(phase=phase,engine=engine,active=active,status='incomplete')
    log.append(sample)
    read=getattr(cmd,'read_policy',None)
    require(callable(read) and daemon(cmd)==engine,'missing host policy')
    net,=json.loads(cmd('network','inspect','bridge'),object_pairs_hook=unique)
    sample['bridge']=dict(id=net['Id'],device=net.get('Options',{}).get(BRIDGE),
                          members=sorted(net['Containers']))
    require(net['Name']=='bridge' and net['Options'][BRIDGE]=='docker0' and net['Driver']=='bridge'
            and net['Scope']=='local' and net['EnableIPv6'] is False and
            set(net['Containers'])==({active} if active else set()),'upstream bridge scope')
    if active:
        peer=net['Containers'][active]
        seen=sample['bridge']['endpoint']={k:peer.get(k) for k in
                                            ('EndpointID','IPv4Address','IPv6Address')}
        require(seen==endpoint(audit['live'],active,net['Id']),'bridge endpoint drift')
    report=json.loads(canonical(read(phase)))
    sample['policy']=report
    validate(report,audit['resolved'],host)
    require(daemon(cmd)==engine,'policy engine drift')
    sample['status']='observed'
    return dict(engine=engine,network=net['Id'],policy=report)


def finish(cmd,engine,volume,*,aborting=False):
    audit=volume['upstream']
    host=volume['private_network']['before']['host']
    if aborting:audit['aborted']=True
    audit['after']=capture(cmd,engine,audit,host,'after')
    require(audit['after']==audit['before'],'firewall drift')
    if aborting:return
    require(audit.get('running')==audit['before'],'firewall drift')


def replay(audit,engine,cid,host):
    require('aborted' not in audit,'aborted upstream')
    ref=audit['before']
    require(ref==audit['running']==audit['after'] and ref['network']==audit['live']['networks']['bridge']['NetworkID']
            and ref['engine']==engine,'archived firewall drift')
    validate(ref['policy'],audit['resolved'],host)
    history=audit['policy_observations']
    require(len(history)==4,'policy observation history')
    observed=history[2]['bridge'].get('endpoint')
    require(observed==endpoint(audit['live'],cid,ref['network']),'bridge endpoint drift')
    expected=[]
    for phase in ('before','prestart','running','after'):
        active=cid if phase=='running' else None
        expected.append(dict(phase=phase,engine=engine,active=active,status='observed',
                             bridge=dict(id=ref['network'],device='docker0',members=[cid] if active else []),
                             policy=ref['policy']))
        if active:expected[-1]['bridge']['endpoint']=observed
    require(canonical(expected)==canonical(audit['policy_observations']),'policy observation history')
