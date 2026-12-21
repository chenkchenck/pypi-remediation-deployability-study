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
            def reorder(values):
                return check(dict(info,Config=dict(info['Config'],Env=values)))
            self.assertEqual(reorder(env[::-1])['env_keys'],['PYTHON_VERSION','PATH'])
            for altered in [env[:1],env+env[:1],['PATH=/tmp',env[1]]]:
                with self.assertRaisesRegex(ValueError,'fixture environment'):reorder(altered)
            for key,value in dict(NetworkMode='host',PidMode='host',Binds=['unexpected'],CapAdd=['ALL'],
                                  Privileged=True,ReadonlyRootfs=False,PidsLimit=129,SecurityOpt=[],
                                  MemorySwap=0,DeviceRequests=[{}],CgroupParent='/foreign').items():
                with self.assertRaisesRegex(ValueError,'fixture '+key):
                    check(dict(info,HostConfig={**host,key:value}))
            for changes,reason in [({'Mounts':[{}]},'mounts'),({'Image':'other'},'identity'),
                                  ({'Config':dict(info['Config'],Env=env+['EXTRA=1'])},'environment'),
                                  ({'Config':dict(info['Config'],User='0')},'user')]:
                with self.assertRaisesRegex(ValueError,'fixture '+reason):check({**info,**changes})

    def test_pair_identity(self):
        from trial import verify_pair
        a=dict(id='a',pid=4,group=[[1,2],[1,3]])
        start=dict(parent=[1,2],snapshot=dict(group=[1,4]),init=dict(pid=5))
        verify_pair(a,a,start,'b',['a','b'])
        for other,opening,children,reason in [
            (dict(a,pid=3),start,['a','b'],'anchor changed'),
            (a,start,['a','b','c'],'sibling inventory'),
            (a,dict(start,parent=[1,6]),['a','b'],'scope collision'),
            (a,dict(start,snapshot=dict(group=[1,3])),['a','b'],'scope collision'),
            (a,dict(start,init=dict(pid=4)),['a','b'],'process collision')]:
            with self.assertRaisesRegex(ValueError,reason):verify_pair(a,other,opening,'b',children)

class Queue(unittest.TestCase):
    def test_queue(self):
        import sys
        sys.path.append(str(base.parent))
        from trial import QUEUE,host_contract
        from diskprobe import bindings
        host=dict(NetworkMode='none',IpcMode='none',CgroupnsMode='private',PidMode='',
                  Privileged=False,ReadonlyRootfs=True,PublishAllPorts=False,AutoRemove=False,
                  Runtime='evidence',CapDrop=['ALL'],SecurityOpt=['no-new-privileges'],
                  NanoCpus=2000000000,Memory=4294967296,MemorySwap=4294967296,PidsLimit=128,
                  CgroupParent='/'+base.name,RestartPolicy={'Name':'no','MaximumRetryCount':0},
                  Binds=bindings(base),Tmpfs=QUEUE)
        def check():host_contract(host,'65534:65534',base.name,root=base)
        check()
        for value in [None,{},dict(QUEUE,extra='rw'),{'/dev/mqueue':'rw'}]:
            host['Tmpfs']=value
            with self.assertRaisesRegex(ValueError,'read-only queue'):check()
