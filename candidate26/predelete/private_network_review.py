"""Offline synthetic consistency check. Artifact provenance must be verified separately."""
import re
from closed import isolated
from snapshot import need
from cold_schedule import ORDER,ONLINE

def review(volume,rows,image):
    cell=volume['execution_id']
    t=volume['private_network']
    need(list(rows)==ORDER and volume['cold_cell']['status']=='synthetic-retired'
         and volume['cold_cell']['production_eligible'] is False
         and volume['cold_cell']['terminal']=='INCONCLUSIVE','cold scope')
    need(t['status']=='synthetic-closed' and t['production_eligible'] is False and t['removed'] is True,
         'network closure')
    first=t['initial']
    isolated(first)
    need(all(first==t[k] for k in ('before','after','final')) and
         all(re.fullmatch(r'net:\[[1-9][0-9]*\]',first[k]) for k in ('net','host')),'namespace continuity')
    name='fixture26-'+cell
    nid=t['id']
    net=t['admission']
    need(re.fullmatch('[0-9a-f]{64}',nid) and net['Id']==nid and net['Name']==t['name']==name
         and net['Labels']['stage2']==cell and net['Internal'] is True and net['EnableIPv6'] is False
         and net['Scope']=='local' and net['Driver']=='bridge' and net['Containers']=={}
         and net['Options']['com.docker.network.bridge.gateway_mode_ipv4']=='isolated'
         and net['IPAM']['Config']==[dict(Subnet='172.30.0.0/24',Gateway='172.30.0.1')],'network admission')
    pair=volume['pair_attempt']
    ids=pair['ids']
    engines=[x['engine'] for x in volume['daemon_facts']]
    need(pair['status']=='sealed' and pair['schedule']==volume['cold_schedule_sha256']==volume['cold_cell']['schedule']
         and len(ids)==len(set(ids))==len(set(engines))==2 and
         all(re.fullmatch('[a-f0-9]{64}',i) for i in ids),'peer binding')
    for cid,engine,owner,peer in zip(ids,engines,volume['owned_peers'],volume['cold_seal']['peers'],strict=True):
        need(owner==dict(id=cid,daemon=engine,status='removed') and
             peer['id']==cid and peer['daemon']==engine and peer['image']==image,'peer closure')
    from proxy_lifetime import validate_interval,bind_upstream
    bind_upstream(volume,volume['cold_seal']['peers'][1])
    left,right=(rows[k] for k in ONLINE)
    boot=left['parent']['boot']
    need(boot and boot==right['parent']['boot'] and
         len({p['pid'] for p in volume['cold_seal']['peers']})==2,'proxy host')
    for peer in volume['cold_seal']['peers']:
        validate_interval(peer,left['outer_before']['at'],right['closed']['at'],boot,volume['seal_attempt'])
    proxy=ids[0]
    reference=None
    seen=set(ids)
    for stage in ONLINE:
        row=rows[stage]
        cid=row['id']
        need(cid not in seen and row['stage']==stage and row['joined_cell']==cell
             and row['proxy_id']==proxy and row['network_id']==nid,'client binding')
        seen.add(cid)
        before,during=row['proxy_before'],row['proxy_during']
        need(before==row['proxy_after'] and set(before['members'])=={proxy} and
             set(during['members'])=={proxy,cid} and during['members'][proxy]==before['members'][proxy]
             and before['network_id']==during['network_id']==nid and
             before['proxy']==during['proxy'] and before['attachment']==during['attachment']
             and (reference is None or before==reference),'endpoint continuity')
        from proxy_contract import address_plan
        proof=before['attachment']
        need(proof['proxy']==proxy and proof['network']==nid and proof['image']==image
             and proof['started']==volume['cold_seal']['peers'][0]['started']
             and proof['plan']==address_plan(net['IPAM'],during['members'])
             and proof['member']==before['members'][proxy] and before['proxy']['address']=='172.30.0.2',
             'attachment binding')
        reference=before
        for key,expected in [('proxy',proxy),('client',cid)]:
            m=during[key]
            h=m['host']
            need(m['id']==expected and m['network_id']==nid and m['image']==m['image_id']==image
                 and m['user']=='65534:65534' and h['NetworkMode']==name and h['Dns']==['127.0.0.1']
                 and not any(h[k] for k in ('ExtraHosts','Links','PortBindings','PublishAllPorts','CapAdd'))
                 and h['ReadonlyRootfs'] is True and h['Privileged'] is False and h['IpcMode']=='none'
                 and h['CapDrop']==['ALL'] and 'no-new-privileges' in h['SecurityOpt']
                 and during['members'][expected]['IPv4Address']==m['address']+'/24'
                 and not during['members'][expected]['IPv6Address'],'endpoint confinement')
    return dict(network_id=nid,cell=cell,scope='synthetic',production_eligible=False)
