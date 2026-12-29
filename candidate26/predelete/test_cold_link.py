"""Synthetic host admission. No Docker or external connections."""
import json,sys,tempfile,unittest
from types import SimpleNamespace
from pathlib import Path
from unittest.mock import Mock
sys.path.append(str(Path(__file__).resolve().parents[1]))
from cold_link import PrivateLink,PROGRAM,digest
from cold_sidecar import manifest
from transfer_host import Windows
from transfer_mounts import contract
from request_window import canonical

class Link(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        root=Path(tmp.name)
        for name in ['handoff/requests','handoff/responses','handoff/control','proxy/simple','proxy/files','audit','report','src']:
            (root/name).mkdir(parents=True)
        uid='a'*32
        doc=manifest(uid,[dict(target_id='synthetic-'+uid,python_version='3.12',run_id='123',
            execution_id=str(i+1)*32,stage=stage) for i,stage in enumerate(['dependency_resolution','dependency_acquisition'])])
        windows=Windows(root,doc)
        self.ident=doc['bindings'][0]
        self.ctx=windows.control/'context'
        self.ctx.write_bytes(canonical(dict(self.ident,active=True,window_start_utc='2026-01-01T00:00:00Z')))
        self.pid='a'*64
        self.cid='c'*64
        self.nid='b'*64
        self.image='sha256:'+'f'*64
        self.s=SimpleNamespace(head=dict(cell=uid,image=self.image),cursor=5,doc=doc,capture_outputs=Mock(),
            volume={'pair_attempt':dict(status='incomplete',ids=[self.pid,'d'*64])})
        self.link=PrivateLink(self.cmd,root,root/'src',self.s,windows,self.pid,self.nid,['PATH=/bin'])
        self.net=dict(Name=self.link.name,Id=self.nid,Scope='local',Internal=True,Driver='bridge',EnableIPv6=False,
            Options={'com.docker.network.bridge.gateway_mode_ipv4':'isolated'},Containers={},
            IPAM=dict(Driver='default',Config=[dict(Subnet='172.30.0.0/24',Gateway='172.30.0.1')]))
        self.peer=self.member(self.pid,2)
        mounts=contract(root,'private')
        mounts.update({'/cache':(root/'proxy',False),'/src':(root/'src',False),'/cache/simple':(root/'proxy/simple',True),
                       '/cache/files':(root/'proxy/files',True),'/audit':(root/'audit',True)})
        self.peer['Mounts']=[dict(Source=str(path),Destination=k,Type='bind',RW=rw,Propagation='rprivate')
                             for k,(path,rw) in mounts.items()]
        self.row=dict(self.ident,id=self.cid,container=self.cid)

    def cmd(self,*args):
        if args==('network','inspect',self.nid):return json.dumps([self.net])
        self.assertEqual(args,('inspect',self.pid))
        return json.dumps([self.peer])

    def member(self,cid,i):
        addr='172.30.0.'+str(i)
        eid=str(i)*64
        self.net['Containers'][cid]=dict(IPv4Address=addr+'/24',IPv6Address='',EndpointID=eid)
        return dict(Id=cid,Image=self.image,Config=dict(Image=self.image,User='65534:65534',Env=['PATH=/bin']),
            HostConfig=dict(Memory=268435456,MemorySwap=268435456,PidsLimit=32,NanoCpus=1000000000,
                PidMode='',RestartPolicy=dict(Name='no'),NetworkMode=self.link.name,PortBindings={},PublishAllPorts=False,Links=[],ReadonlyRootfs=True,
                Privileged=False,IpcMode='none',CapDrop=['ALL'],CapAdd=[],SecurityOpt=['no-new-privileges'],
                Dns=['127.0.0.1'],ExtraHosts=[]),State=dict(Running=True,Paused=False,Restarting=False,StartedAt='t'),
            RestartCount=0,Path='/usr/local/bin/python',Args=['-I','-S','-B','-c',PROGRAM,digest(self.link.windows.raw)],
            NetworkSettings=dict(Networks={self.link.name:dict(NetworkID=self.nid,IPAddress=addr,IPPrefixLen=24,EndpointID=eid)}))

    def during(self):
        self.link.begin(self.row)
        self.row['proxy_during']=self.link.observe(self.row,self.member(self.cid,3))
        del self.net['Containers'][self.cid]

    def test_pair(self):
        self.during()
        self.link.finish(self.row)
        self.s.capture_outputs.assert_called_once_with(self.link.root,self.row)

    def test_network(self):
        self.net['Internal']=False
        with self.assertRaisesRegex(ValueError,'private bridge'):self.link.begin(self.row)

    def test_residual(self):
        self.during()
        self.member(self.cid,3)
        with self.assertRaisesRegex(ValueError,'private bridge'):self.link.finish(self.row)
        self.s.capture_outputs.assert_not_called()

    def test_context(self):
        self.during()
        data=self.ctx.read_bytes()
        self.ctx.unlink()
        self.ctx.write_bytes(data)
        with self.assertRaisesRegex(ValueError,'context changed'):self.link.finish(self.row)
        self.s.capture_outputs.assert_not_called()

    def test_mailbox(self):
        self.peer['Mounts'][0]['RW']=True
        with self.assertRaisesRegex(ValueError,'handoff direction'):self.link.begin(self.row)

    def test_proxy(self):
        self.peer['Config']['Env'].append('http_proxy=unexpected')
        with self.assertRaisesRegex(ValueError,'private proxy'):self.link.begin(self.row)

    def test_endpoint(self):
        self.link.begin(self.row)
        target=self.member(self.cid,3)
        self.net['Containers'][self.cid]['EndpointID']='7'*64
        with self.assertRaisesRegex(ValueError,'cold endpoint'):self.link.observe(self.row,target)

    def test_limits(self):
        self.peer['HostConfig']['PidsLimit']=0
        with self.assertRaisesRegex(ValueError,'private proxy limits'):self.link.begin(self.row)
