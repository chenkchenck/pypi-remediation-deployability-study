import sys,unittest
from pathlib import Path
from contextlib import contextmanager
from unittest.mock import patch,Mock
from types import SimpleNamespace
sys.path.append(str(Path(__file__).resolve().parents[1]))
from cold_cell import run,ORDER,Peers,trial


class Engine:
    def __init__(self,k):
        self.identity=k*32
        self.cid=k*64
        self.calls=[]
        self.alive=True
        self.fail=False
    def __call__(self,*args):
        if args==('info','--format','{{.ID}}'):return self.identity
        if args==('ps','-aq','--no-trunc'):return self.cid if self.alive else ''
        if args==('rm','-f',self.cid):
            self.calls.append(args)
            if self.fail:raise RuntimeError('cleanup')
            self.alive=False
            return self.cid
        raise AssertionError(args)


class Cell(unittest.TestCase):
    def test_order(self):
        for failure in ('launch','collect','cleanup','daemon','network','tail',None):
            with self.subTest(failure=failure):
                a,b=Engine('a'),Engine('b')
                volume=dict(synthetic=True,production_eligible=False)
                retained={}
                trace=[]
                schedule=Mock(pin='pin',cursor=10)
                @contextmanager
                def launch(s,owners):
                    trace.append('enter')
                    owners.register(a,a.identity,a.cid)
                    if failure=='launch':raise RuntimeError(failure)
                    owners.register(b,b.identity,b.cid)
                    try:yield SimpleNamespace(root='root',schedule=s,proxy=a.cid)
                    finally:
                        trace.append('exit')
                        if failure=='network':raise RuntimeError(failure)
                def clients(*args):
                    trace.append('clients')
                    if failure=='collect':raise RuntimeError(failure)
                    if failure=='daemon':a.identity='x'*32
                    if failure=='cleanup':a.fail=True
                    remove=args[-1]
                    remove(a,a.cid)
                    remove(b,b.cid)
                    volume['pair_attempt']=dict(status='sealed')
                def tail(*args):
                    trace.append('tail')
                    self.assertFalse(a.alive or b.alive)
                    if failure=='tail':raise RuntimeError(failure)
                    retained.update(dict.fromkeys(ORDER))
                    volume['tail_attempt']=dict(status='retired')
                with patch('cold_cell.Schedule',return_value=schedule),patch.object(trial,'cmd',a), \
                     patch.object(trial,'cold_prefix',side_effect=lambda *a:trace.append('prefix')), \
                     patch.object(trial,'cold_clients',side_effect=clients),patch.object(trial,'cold_completion',side_effect=tail):
                    def start():run('root',volume,'image',None,None,None,None,None,retained,launch)
                    if failure:
                        with self.assertRaisesRegex((RuntimeError,ValueError),failure):start()
                        self.assertEqual(volume['cold_cell']['status'],'incomplete')
                        if failure!='tail':self.assertNotIn('tail',trace)
                    else:
                        start()
                        self.assertEqual(trace,['prefix','enter','clients','exit','tail'])
                        self.assertFalse(volume['cold_cell']['production_eligible'])
                    self.assertEqual(len(a.calls),int(failure!='daemon'))
                    self.assertEqual(len(b.calls),int(failure!='launch'))
                    with self.assertRaisesRegex(ValueError,'cell scope'):start()

    def test_unregistered(self):
        p=Peers({})
        a=Engine('a')
        p.register(a,a.identity,a.cid)
        with self.assertRaisesRegex(ValueError,'removal owner'):p.remove(Engine('b'),a.cid)
        self.assertFalse(a.calls)
        p.cleanup()
        self.assertFalse(a.alive)

    @patch.dict('os.environ',GITHUB_RUN_ID='123',GITHUB_RUN_ATTEMPT='1',GITHUB_SHA='f'*40)
    def test_project(self):
        from cold_collect import project,canonical,digest
        from cold_schedule import Schedule,CONFIG,IMAGES,ONLINE,fingerprint
        from cold_sidecar import manifest
        from types import MethodType
        cell='a'*32
        ids=[dict(target_id='synthetic-'+cell,python_version='3.12',run_id='123',stage=k,
                  execution_id=str(i+1)*32) for i,k in enumerate(ONLINE)]
        head=dict(cell=cell,image=CONFIG['3.12'],manifest=IMAGES['3.12'],commit='f'*40,run_id='123',
                  python_version='3.12',resource_sha256=fingerprint,attempt='1')
        s=SimpleNamespace(head=head,doc=manifest(cell,ids),cursor=6,verify=Mock(),client_receipts=[],
                          retired=[None]*4,volume={'pair_attempt':{'status':'incomplete'}})
        s.bind_clients=MethodType(Schedule.bind_clients,s)
        link=SimpleNamespace(schedule=s,proxy='c'*64,nid='d'*64)
        for i,ident in enumerate(ids):
            cid=str(i+1)*64
            row=dict(ident,container=cid,id=cid,proxy_id=link.proxy,network_id=link.nid,proxy_ip='172.30.0.2',
                     synthetic=True,production=False,joined_cell=cell,image=head['image'],commit=head['commit'],
                     resource_sha256=fingerprint,attempt='1',removed=True,context=ident,
                     state=dict(ExitCode=0),proxy_during={'client':{'id':cid}})
            if i==0:row.update(report_b64='',report_sha256='',report={},frozen_dependencies=[])
            raw=canonical(row)
            s.client_receipts.append(raw)
            s.retired.append((cid,digest(raw)))
        receipt=project(link)
        self.assertEqual(receipt['image'],IMAGES['3.12'])
        self.assertFalse(receipt['proxy_removed'])
        for k,v in [('network_id','other'),('commit','b'*40),('image',CONFIG['3.13']),('production',True)]:
            s.client_receipts[-1]=canonical(dict(row,**{k:v}))
            with self.assertRaisesRegex(ValueError,'host transport identity'):project(link)
