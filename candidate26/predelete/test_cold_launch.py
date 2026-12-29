import json,sys,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.append(str(Path(__file__).resolve().parents[1]))
from cold_launch import bridge,OPTION,READY
from cold_host import FIELDS,pair
from cold_link import PROGRAM
import test_cold_link
from cold_cell import Peers
from cold_launch import create_private

class Engine:
    def __init__(self,letter):
        self.id=letter*32
        self.ops=[]
        self.net=dict(Id='e'*64,Name='fixture26-'+self.id,Labels=dict(stage2=self.id),
            Containers={},EnableIPv6=False,Internal=True,Driver='bridge',Scope='local',
            Options={OPTION:'isolated'},IPAM=dict(Config=[dict(Subnet='172.30.0.0/24',Gateway='172.30.0.1')]))
        self.data=dict(ID=self.id,CgroupDriver='cgroupfs',CgroupVersion='2',SecurityOptions=['name=seccomp'],
            **dict.fromkeys(FIELDS[3:],True))

    def __call__(self,*args,**kwargs):
        self.ops.append(args)
        if args[0]=='info':return self.id if args[2]=='{{.ID}}' else json.dumps(self.data)
        if args[:2]==('network','inspect'):return json.dumps([self.net])
        if args[:2]==('network','ls'):return ''
        if args[:2] in [('network','create'),('network','rm')]:return self.net['Id']
        if args[0]=='create':
            self.peer['HostConfig']['Binds']=[a[9:] for a in args if a.startswith('--volume=')]
            return self.peer['Id']
        if args[0]=='inspect':return json.dumps([self.peer])
        if args[0]=='start':return self.peer['Id']
        if args[0]=='exec' and args[-1]==READY:return 'ready'
        raise AssertionError(args)

class Launch(unittest.TestCase):
    def test_pair(self):
        a,b=Engine('a'),Engine('b')
        self.assertEqual(pair(a,b,{}),[a.id,b.id])
        with self.assertRaisesRegex(ValueError,'same engine'):pair(a,a,{})
        for k in FIELDS[3:]:
            with patch.dict(b.data,{k:False}),self.assertRaisesRegex(ValueError,'unsupported resource'):pair(a,b,{})
        with patch.dict(b.data,CgroupDriver='none'),self.assertRaisesRegex(ValueError,'unsupported resource'):pair(a,b,{})

    def test_cleanup(self):
        for failure in ('launch','exposed','residual'):
            e=Engine('a')
            if failure=='exposed':e.net['Internal']=False
            with self.assertRaisesRegex(ValueError,dict(launch='launch',exposed='isolation',residual='residual')[failure]):
                with bridge(e,e.id,e.id,{}):
                    if failure=='residual':e.net['Containers']['foreign']={}
                    else:raise ValueError('launch')
            self.assertEqual(sum(x[:2]==('network','rm') for x in e.ops),int(failure!='residual'))

    def test_private(self):
        for corrupt in (True,False):
            fixture=test_cold_link.Link()
            fixture.setUp()
            self.addCleanup(fixture.doCleanups)
            e=Engine('a')
            e.peer=fixture.peer
            e.peer['State']['Status']='created'
            if corrupt:e.peer['Config']['Env'].append('http_proxy=foreign')
            p=Peers({})
            l=fixture.link
            def start():return create_private(e,e.id,p,l.root,l.src,l.windows,l.schedule,l.nid,l.env)
            if corrupt:
                with self.assertRaisesRegex(ValueError,'private creation'):start()
            else:self.assertEqual(start().proxy,fixture.pid)
            self.assertEqual(p.log[0]['id'],fixture.pid)
            self.assertEqual(any(x[0]=='start' for x in e.ops),not corrupt)
            self.assertIn(PROGRAM,next(x for x in e.ops if x[0]=='create'))
