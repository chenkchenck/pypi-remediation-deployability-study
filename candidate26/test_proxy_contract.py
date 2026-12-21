import unittest
from pathlib import Path
from proxy_contract import snapshot


class Proxy(unittest.TestCase):
    def setUp(self):
        uid='e'*32
        net='fixture26-'+uid
        self.r=dict(synthetic=True,execution_id=uid,stage='dependency_acquisition',admission_probe=True,
                    target_id='synthetic-'+uid,proxy_id='p',container='t',network_id='n',
                    proxy_ip='172.30.0.2',image='frozen')
        self.net=dict(Name=net,Id='n',Internal=True,Driver='bridge',EnableIPv6=False,Scope='local',
                      Containers={'p':{'IPv4Address':'172.30.0.2/16'},'t':{'IPv4Address':'172.30.0.3/16'}})
        self.net['IPAM']=dict(Driver='default',Config=[dict(Subnet='172.30.0.0/16',Gateway='172.30.0.1')])
        for cid,eid in [('p','a'*64),('t','b'*64)]:
            self.net['Containers'][cid].update(IPv6Address='',EndpointID=eid)
        def info(cid,ip):
            h=dict(NetworkMode=net,PortBindings={},PublishAllPorts=False,Links=None,
                   ReadonlyRootfs=True,Privileged=False,IpcMode='none',CapDrop=['ALL'],CapAdd=None,
                   SecurityOpt=['no-new-privileges'],Dns=['127.0.0.1'] if cid=='t' else [],
                   ExtraHosts=['files.pythonhosted.org:127.0.0.1'] if cid=='p' else [])
            return dict(Id=cid,Image='image',Config=dict(Image='frozen',User='65534:65534'),HostConfig=h,
                        State=dict(Running=True),NetworkSettings=dict(Networks={net:dict(NetworkID='n',IPAddress=ip,IPPrefixLen=16,EndpointID=self.net['Containers'][cid]['EndpointID'])}))
        self.t=info('t','172.30.0.3')
        self.p=info('p','172.30.0.2')
        self.p['Mounts']=[dict(Type='bind',Propagation='rprivate',Destination='/'+name,Source='/root/'+path,
                               RW=bool(path)) for name,path in {'cache/files':'proxy/files','cache/simple':'proxy/simple',
                               'audit':'audit','origin':'','cache':'','origin.py':'','src':''}.items()]

    def check(self):
        return snapshot(self.r,Path('/root'),self.net,self.p,self.t)

    def test_internal(self):
        self.assertTrue(self.check()['internal'])

    def test_altered(self):
        for obj,k,v,reason in [(self.net,'Internal',False,'boundary'),(self.net,'EnableIPv6',True,'boundary'),
                (self.net,'Containers',{},'membership'),(self.r,'synthetic',False,'fixture'),
                (self.t['HostConfig'],'Dns',[],'client identity'),(self.t['HostConfig'],'Privileged',True,'confinement'),
                (self.p['HostConfig'],'ExtraHosts',[],'route'),(self.p['Mounts'][0],'Source','/other','mounts'),
                (self.t['HostConfig'],'PortBindings',{'8080':[]},'attachment')]:
            old=obj[k]
            obj[k]=v
            with self.subTest(k=k),self.assertRaisesRegex(ValueError,reason):
                self.check()
            obj[k]=old

    def test_endpoint_binding(self):
        from unittest.mock import patch
        self.check()
        endpoint=self.net['Containers']['t']
        link=self.t['NetworkSettings']['Networks'][self.net['Name']]
        for obj,key,value,reason in [
                (endpoint,'IPv4Address','172.30.0.3/8','endpoint address'),
                (endpoint,'IPv6Address','::1','endpoint address'),
                (endpoint,'IPv4Address','172.30.0.1/16','endpoint address'),
                (endpoint,'EndpointID','a'*64,'endpoint identity'),
                (endpoint,'EndpointID','f'*64,'endpoint binding'),
                (link,'IPPrefixLen',24,'address binding'),
                (self.net['IPAM']['Config'][0],'Gateway','172.31.0.1','internal subnet')]:
            with self.subTest(key=key,value=value),patch.dict(obj,{key:value}),self.assertRaisesRegex(ValueError,reason):
                self.check()

    def test_reconnected_proxy(self):
        from copy import deepcopy
        self.r['proxy_before']=deepcopy(self.check())
        self.check()
        self.net['Containers']['p']['EndpointID']='c'*64
        self.p['NetworkSettings']['Networks'][self.net['Name']]['EndpointID']='c'*64
        with self.assertRaisesRegex(ValueError,'proxy endpoint changed'):
            self.check()

    def test_cell_pin(self):
        from copy import deepcopy
        from proxy_contract import pin_cell
        cell=dict(network_admitted=dict(inspection=self.net),proxy_id='p')
        view=self.check()
        pin_cell(cell,view)
        changed=deepcopy(view)
        changed['proxy']['endpoint_id']='d'*64
        with self.assertRaisesRegex(ValueError,'cross-stage proxy drift'):
            pin_cell(cell,changed)
        self.net['IPAM']['Config'][0]['Gateway']='172.30.0.9'
        with self.assertRaisesRegex(ValueError,'admitted bridge'):
            pin_cell(cell,view)
