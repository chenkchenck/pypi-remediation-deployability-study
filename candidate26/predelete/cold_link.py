"""Host checks for the private half of the disconnected synthetic cell."""
import json,re
from snapshot import need
from request_window import snapshot,unique
from transfer_mounts import check
from proxy_contract import member
from cold_sidecar import attachment
from index_evidence import digest

PROGRAM=("import sys;sys.path.insert(0,'/src');from pathlib import Path;"
         "from isolated_transfer import supervised_private;"
         "supervised_private(Path('/transfer/control'),sys.argv[1])")


class PrivateLink:
    def __init__(self,cmd,root,src,schedule,windows,proxy,nid,env):
        self.cmd,self.root,self.src=cmd,root,src
        self.schedule,self.windows=schedule,windows
        self.name='fixture26-'+schedule.head['cell']
        need(windows.root==root and all(re.fullmatch('[0-9a-f]{64}',k) for k in (proxy,nid)),
             'private binding')
        self.proxy,self.nid=proxy,nid
        self.env=sorted(env)
        self.anchor=None

    def inspect(self,*args):
        obj,=json.loads(self.cmd(*args),object_pairs_hook=unique)
        return obj

    def confinement(self,peer):
        # Inspect actual bind mappings before first execution and again while live.
        h=peer['HostConfig']
        need(h['Memory']==h['MemorySwap']==268435456 and h['PidsLimit']==32
             and h['NanoCpus']==1000000000 and not h['PidMode']
             and h['SecurityOpt']==['no-new-privileges'] and h['PublishAllPorts'] is False
             and h['RestartPolicy']['Name']=='no' and all(not h.get(k) for k in
             ('Links','Ports','Mounts','DnsSearch','DnsOptions','GroupAdd','Devices','DeviceRequests','DeviceCgroupRules','Tmpfs','VolumesFrom')),
             'private proxy limits')
        check(self.root,'private',peer)
        need(all(type(m['RW']) is bool for m in peer['Mounts']),'private mount mode')
        mounts={m['Destination']:(m['Source'],m['RW']) for m in peer['Mounts']
                if not m['Destination'].startswith('/transfer/')}
        need(mounts=={'/src':(str(self.src),False),'/cache':(str(self.root/'proxy'),False),
                      '/cache/files':(str(self.root/'proxy/files'),True),
                      '/cache/simple':(str(self.root/'proxy/simple'),True),
                      '/audit':(str(self.root/'audit'),True)} and len(peer['Mounts'])==8,'private mounts')

    def observe(self,row,target=None):
        name,nid=self.name,self.nid
        net=self.inspect('network','inspect',nid)
        peer=self.inspect('inspect',self.proxy)
        ids={self.proxy}
        if target is not None:
            need(target['Id']==row['id']==row['container']!=self.proxy,'client id')
            ids.add(target['Id'])
        need(net['Name']==name and net['Id']==nid and net['Scope']=='local'
             and net['Internal'] is True and net['Driver']=='bridge' and net['EnableIPv6'] is False
             and net['Options'].get('com.docker.network.bridge.gateway_mode_ipv4')=='isolated'
             and set(net['Containers'])==ids and net['IPAM']['Config']==[
                 dict(Subnet='172.30.0.0/24',Gateway='172.30.0.1')],'private bridge')
        image=self.schedule.head['image']
        private=member(peer,name,nid,image)
        need(private['id']==self.proxy and private['image_id']==image and private['address']=='172.30.0.2'
             and not private['host']['ExtraHosts'] and private['host']['Dns']==['127.0.0.1']
             and peer['Path']=='/usr/local/bin/python' and peer['Args']==[
                 '-I','-S','-B','-c',PROGRAM,digest(self.windows.raw)]
             and sorted(peer['Config']['Env'])==self.env,'private proxy')
        self.confinement(peer)
        # Client receipt remains bound to joined_cell. The transport uses its own manifest schema.
        transport=dict(self.schedule.doc['bindings'][self.schedule.cursor-5],synthetic=True,
                       production_eligible=False,admission_probe=True,attempt='1',cold_manifest=self.schedule.doc)
        proof=attachment(transport,net,peer,target)
        if self.anchor is None:self.anchor=proof
        need(proof==self.anchor,'private endpoint drift')
        result=dict(attachment=proof,proxy=private,members=net['Containers'],network_id=nid)
        if target is not None:
            client=member(target,name,nid,image)
            need(client['image_id']==image and client['host']['Dns']==['127.0.0.1']
                 and not client['host']['ExtraHosts'],'private client')
            result['client']=client
        return result

    def begin(self,row):
        from report_guard import before
        s=self.schedule
        need(s.cursor in (5,6) and s.volume['pair_attempt']['ids'][0]==self.proxy
             and s.volume['pair_attempt']['status']=='incomplete','private order')
        ident=s.doc['bindings'][s.cursor-5]
        self.windows.verify(s.doc)
        ctx,key=snapshot(self.windows.control/'context')
        need(all(row[k]==ctx[k]==v for k,v in ident.items()),'private context')
        row.update(context=ctx,context_key=key,proxy_id=self.proxy,network_id=self.nid,proxy_ip='172.30.0.2')
        row['proxy_before']=self.observe(row)
        if s.cursor==5:before(self.root/'report',row)

    def finish(self,row):
        self.windows.verify(self.schedule.doc)
        need(snapshot(self.windows.control/'context')==(row['context'],row['context_key']),'context changed')
        row['proxy_after']=self.observe(row)
        need(row['proxy_before']==row['proxy_after'] and 'client' in row['proxy_during'],'private continuity')
        self.schedule.capture_outputs(self.root,row)
