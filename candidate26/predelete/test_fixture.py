import unittest
from trial import inspect_fixture,base

class Fixture(unittest.TestCase):
    def test_pair(self):
        env=['PATH=/usr/bin','PYTHON_VERSION=3.11.1']
        host=dict(NetworkMode='none',IpcMode='none',CgroupnsMode='private',PidMode='',
                  Privileged=False,ReadonlyRootfs=True,PublishAllPorts=False,AutoRemove=False,
                  Runtime='evidence',CapDrop=['ALL'],SecurityOpt=['no-new-privileges'],
                  NanoCpus=2000000000,Memory=4294967296,MemorySwap=4294967296,PidsLimit=128,
                  CgroupParent='/'+base.name,RestartPolicy={'Name':'no','MaximumRetryCount':0})
        for live in (False,True):
            info=dict(Id='target',Image='fixture',State=dict(Running=live,Status='running' if live else 'created'),
                      Config=dict(Env=env,User='65534:65534'),HostConfig=host,Mounts=[])
            def check(row):return inspect_fixture(row,'target','fixture',env,live)
            self.assertEqual(check(info)['state'],info['State']['Status'])
            for key,value in dict(NetworkMode='host',PidMode='host',Binds=['unexpected'],CapAdd=['ALL'],
                                  Privileged=True,ReadonlyRootfs=False,PidsLimit=129,SecurityOpt=[],
                                  MemorySwap=0,DeviceRequests=[{}],CgroupParent='/foreign').items():
                with self.assertRaisesRegex(ValueError,'fixture '+key):
                    check(dict(info,HostConfig={**host,key:value}))
            for changes,reason in [({'Mounts':[{}]},'mounts'),({'Image':'other'},'identity'),
                                  ({'Config':dict(info['Config'],Env=env+['EXTRA=1'])},'environment'),
                                  ({'Config':dict(info['Config'],User='0')},'user')]:
                with self.assertRaisesRegex(ValueError,'fixture '+reason):check({**info,**changes})
