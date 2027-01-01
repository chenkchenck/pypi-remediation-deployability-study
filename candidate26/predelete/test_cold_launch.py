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
            e.peer['State'].update(Status='created',Running=False,Pid=0,Error='',Dead=False,OOMKilled=False)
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

    def test_prestart(self):
        for case,why in [('running','private initial state'),('pid','private initial state'),
                         ('/cache','private mounts'),('/src','private mounts'),('/audit','private mounts'),
                         ('alias','private mounts'),('mode','private mount mode'),
                         *[(k,'private proxy limits') for k in
                           ('PidMode','RestartPolicy','Tmpfs','SecurityOpt','PublishAllPorts','Devices')]]:
            with self.subTest(case=case):
                f=test_cold_link.Link()
                f.setUp()
                self.addCleanup(f.doCleanups)
                e=Engine('a')
                e.peer=f.peer
                e.peer['State'].update(Status='created',Running=case=='running',Pid=8 if case=='pid' else 0,
                                       Error='',Dead=False,OOMKilled=False)
                for m in e.peer['Mounts']:
                    if m['Destination']==case:m['RW']=not m['RW']
                    if m['Destination']=='/audit':
                        if case=='alias':m['Source']=str(f.link.src)
                        if case=='mode':m['RW']=1
                bad=dict(PidMode='host',RestartPolicy=dict(Name='always'),Tmpfs={'/tmp':'rw'},
                         SecurityOpt=['no-new-privileges','label=disable'],PublishAllPorts=True,Devices=['extra'])
                if case in bad:e.peer['HostConfig'][case]=bad[case]
                peers=Peers({})
                l=f.link
                with self.assertRaisesRegex(ValueError,why):
                    create_private(e,e.id,peers,l.root,l.src,l.windows,l.schedule,l.nid,l.env)
                self.assertEqual(peers.log,[dict(id=f.pid,daemon=e.id,status='owned')])
                self.assertFalse(any(op[0] in ('start','exec') for op in e.ops))

    def test_cell_network_failure_evidence(self):
        from cold_launch import network_window
        for case in ('normal','prefix','cancel','cleanup','lost','changed','unremoved'):
            with self.subTest(case=case):
                volume={}
                facts={'net':'private'}
                final={'net':'other'} if case=='changed' else facts
                if case=='lost':final=ProcessLookupError('gone')
                def exercise():
                    with network_window(volume,123) as trace:
                        if case=='prefix':raise TimeoutError('prefix')
                        trace.update(before=facts,after=facts,removed=case!='unremoved')
                        if case=='cancel':raise KeyboardInterrupt('cancel')
                        if case=='cleanup':raise RuntimeError('cleanup')
                with patch('closed.boundary',side_effect=[facts,final]) as observe:
                    if case=='normal':exercise()
                    else:
                        cls,reason={'prefix':(TimeoutError,'prefix'),'cancel':(KeyboardInterrupt,'cancel'),
                            'cleanup':(RuntimeError,'cleanup'),'lost':(ProcessLookupError,'gone'),
                            'changed':(ValueError,'final namespace drift'),
                            'unremoved':(ValueError,'missing bridge closure')}[case]
                        with self.assertRaisesRegex(cls,reason):exercise()
                    self.assertEqual(observe.call_count,2)
                trace=volume['private_network']
                self.assertEqual(trace['status'],'synthetic-closed' if case=='normal' else 'incomplete')
                self.assertEqual('final' in trace,case!='lost')
                with self.assertRaisesRegex(ValueError,'reused network evidence'):exercise()

    def test_launcher_unwinds_before_outer_check(self):
        import cold_launch as c
        from types import SimpleNamespace
        for fail in ('start','cancel','residual','review','none'):
            with self.subTest(fail=fail):
                e=Engine('a')
                v={}
                owners=Peers(v)
                schedule=SimpleNamespace(head={'cell':e.id},doc={})
                windows=SimpleNamespace(verify=lambda doc:None)
                observations=[]
                def boundary(pid):
                    observations.append((owners.closed,any(a[:2]==('network','rm') for a in e.ops)))
                    return dict(net='private')
                def run(*args):
                    with args[-1](schedule,owners):
                        if fail=='cancel':raise KeyboardInterrupt('cancel')
                        if fail=='residual':e.net['Containers']['foreign']={}
                def invoke():c.exercise(None,v,None,None,None,None,[],None,{},1,None,{})
                with patch.object(c.trial,'cmd',e),patch.object(c,'preflight',return_value=([e.id,'b'*32],[])), \
                     patch.object(c.cold_source,'manifest',return_value={}), \
                     patch.object(c.cold_source,'PIN',c.digest(c.cold_source.canonical({}))), \
                     patch.object(c.cold_source,'prepare',return_value=(None,windows)), \
                     patch.object(c.cold_source,'verify_tree'),patch.object(c,'create_private'), \
                     patch.object(c.cold_upstream,'start',side_effect=RuntimeError('start') if fail=='start' else None), \
                     patch.object(c.closed,'boundary',side_effect=boundary),patch.object(c,'run',side_effect=run), \
                     patch('private_network_review.review',return_value={'scope':'synthetic'},
                           side_effect=ValueError('review') if fail=='review' else None) as check:
                    if fail=='none':invoke()
                    else:
                        with self.assertRaisesRegex(dict(cancel=KeyboardInterrupt,start=RuntimeError,residual=ValueError,review=ValueError)[fail],fail):
                            invoke()
                self.assertEqual(observations,[(False,False)]*2+[(True,fail!='residual')]*2)
                self.assertEqual(check.call_count,int(fail in ('none','review')))
                self.assertEqual(v['network_review'],{'scope':'synthetic'} if fail=='none' else None)
                self.assertEqual(v['private_network']['status'],'synthetic-closed' if fail in ('none','review') else 'incomplete')
