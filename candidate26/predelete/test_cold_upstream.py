import sys,json,unittest,tempfile
from pathlib import Path
from unittest.mock import Mock
from types import SimpleNamespace
sys.path.append(str(Path(__file__).resolve().parents[1]))
from cold_source import build,materialize,PIN,digest
from cold_upstream import start
from cold_cell import Peers
from transfer_mounts import contract
from test_cold_launch import Engine

class Worker(Engine):
    def __init__(self,root):
        super().__init__('b')
        self.root=root
        self.cid='d'*64
        self.started=False
        self.change=lambda d:None
    def __call__(self,*args):
        if args[0]=='create':
            self.argv=args
            return self.cid
        if args[0]=='start':
            self.started=True
            (self.root/'handoff/responses/worker').write_text(self.argv[-1])
            return self.cid
        if args[:2]==('network','inspect'):
            return json.dumps([dict(Id='net',Driver='bridge',Scope='local',EnableIPv6=False,
                Containers={self.cid:dict(EndpointID='e',IPv4Address='172.17.0.2/16')})])
        if args[0]!='inspect':return super().__call__(*args)
        live=self.started
        mounts=dict(contract(self.root,'upstream'),**{'/src':(self.root/'src',False)})
        obj=dict(Id=self.cid,Image='image',Config=dict(Image='image',Env=[],User='65534:65534'),
            Path=self.argv[-5],Args=self.argv[-4:],RestartCount=0,
            State=dict(Status='running' if live else 'created',Running=live,Paused=False,Restarting=False,
                       Error='',StartedAt='t'),
            HostConfig=dict(NetworkMode='bridge',ReadonlyRootfs=True,Privileged=False,CapDrop=['ALL'],
                SecurityOpt=['no-new-privileges'],Memory=268435456,MemorySwap=268435456,PidsLimit=32,
                NanoCpus=1000000000,IpcMode='none',RestartPolicy=dict(Name='no'),
                Binds=[a[9:] for a in self.argv if a.startswith('--volume=')]),
            Mounts=[dict(Type='bind',Propagation='rprivate',Destination=k,Source=str(p),RW=rw)
                    for k,(p,rw) in mounts.items()],
            NetworkSettings=dict(Networks=dict(bridge=dict(NetworkID='net',IPAddress='172.17.0.2',
                                IPPrefixLen=16,GlobalIPv6Address='',EndpointID='e'))))
        self.change(obj)
        return json.dumps([obj])

class Upstream(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=root=Path(tmp.name)
        for k in ('requests','responses','control'):(root/'handoff'/k).mkdir(parents=True)
        materialize(root/'src',build(),PIN)
        self.addCleanup((root/'src/stage2_framework').chmod,0o755)
        self.addCleanup((root/'src').chmod,0o755)
        self.worker=Worker(root)
        self.owners=Peers({})
        first=Engine('a')
        self.owners.register(first,first.id,'c'*64)
        self.schedule=SimpleNamespace(doc={},head={'image':'image'},volume={})
    def launch(self):
        w=SimpleNamespace(verify=Mock(),raw=b'fixture',paths=[None,self.root/'handoff/responses'])
        start(self.worker,self.worker.id,self.owners,self.root,self.root/'src',w,self.schedule,[])
    def test_good(self):
        self.launch()
        self.assertEqual(self.worker.argv[-1],digest(b'fixture'))
        self.assertEqual(self.schedule.volume['upstream']['live']['id'],self.worker.cid)
    def test_same_daemon(self):
        self.worker.id='a'*32
        with self.assertRaisesRegex(ValueError,'upstream owner'):self.launch()
        self.assertFalse(hasattr(self.worker,'argv'))
    def test_credential(self):
        self.worker.change=lambda r:r['Config']['Env'].append('HTTPS_PROXY=unexpected')
        with self.assertRaisesRegex(ValueError,'upstream command'):self.launch()
        self.assertFalse(self.worker.started)
    def test_extra_mount(self):
        self.worker.change=lambda r:r['Mounts'].append(dict(r['Mounts'][-1],Destination='/extra'))
        with self.assertRaisesRegex(ValueError,'upstream mounts'):self.launch()
        self.assertFalse(self.worker.started)
    def test_endpoint(self):
        self.worker.change=lambda r:r['NetworkSettings']['Networks']['bridge'].update(EndpointID='other')
        with self.assertRaisesRegex(ValueError,'upstream endpoint'):self.launch()
        self.assertEqual(len(self.owners.log),2)
