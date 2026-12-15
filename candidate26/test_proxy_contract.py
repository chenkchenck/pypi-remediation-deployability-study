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
        def info(cid,ip):
            h=dict(NetworkMode=net,PortBindings={},PublishAllPorts=False,Links=None,
                   ReadonlyRootfs=True,Privileged=False,IpcMode='none',CapDrop=['ALL'],CapAdd=None,
                   SecurityOpt=['no-new-privileges'],Dns=['127.0.0.1'] if cid=='t' else [],
                   ExtraHosts=['files.pythonhosted.org:127.0.0.1'] if cid=='p' else [])
            return dict(Id=cid,Image='image',Config=dict(Image='frozen',User='65534:65534'),HostConfig=h,
                        State=dict(Running=True),NetworkSettings=dict(Networks={net:dict(NetworkID='n',IPAddress=ip)}))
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
