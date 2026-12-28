import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch
import cold_receipt as audit
from volume_guard import save
from network_cell import OWNER


class Receipts(unittest.TestCase):
    def setUp(self):
        t=tempfile.TemporaryDirectory()
        self.addCleanup(t.cleanup)
        self.root=Path(t.name)
        self.out=self.root/'cold'
        self.out.mkdir()
        self.path=self.out/'3.11.json'
        env=patch.dict('os.environ',GITHUB_RUN_ID='123',GITHUB_SHA='b'*40)
        env.start()
        self.addCleanup(env.stop)
        review=patch('cold_runner.review_capture')
        self.review=review.start()
        self.addCleanup(review.stop)
        k='a'*32
        b=dict(id=k,run='123',attempt='1',commit='b'*40,job='internal',execution=None,cell=['target','3.11','linux/amd64'])
        sha=save(self.root/(k+'.start.json'),dict(binding=b,opened=1))
        def net(at):
            return dict(at=at,claim=k,id='net',name='fixture26-test',
                        inspection=dict(Id='net',Labels={OWNER:k},Name='fixture26-test',Scope='local',
                                        Internal=True,Driver='bridge',Containers={}))
        rows=[dict(execution_id=str(i)*32,removed=True,anchor_removed=True,
                   host_intervals=dict(begin=n,end=n+0.1)) for i,n in enumerate((4,4.5,5,5.5,6,7,10,10.5,11,11.5))]
        self.cell=dict(records=rows,key=b['cell'],cell_id='test',cleanup=True,detached=True,loop='7:1',
            volume_guard=dict(binding=b,start_sha256=sha,status='held'),network_id='net',proxy_id='proxy',
            quarantine='vol',host_recovered=[1,2],network_requested_at=2,network_admitted=net(3),
            network_retiring=net(12),network_removed_at=13,proxy_removed_at=8,offline_sealed_at=9,
            proxy_removed=True,network_removed=True)
        self.cap=dict(binding=b,start_sha256=sha,filename=self.path.name,at=14,network='net',
                      proxy='proxy',executions=[r['execution_id'] for r in rows])
        self.end=dict(binding=b,start_sha256=sha,decision='clean',closed=15,path='vol',recovered=[1,2],loop='7:1')

    def check(self):
        key=self.end['binding']['id']
        sha=save(self.path,self.cell)
        self.cap.setdefault('raw_sha256',sha)
        save(self.root/(key+'.capture.json'),self.cap)
        save(self.root/(key+'.end.json'),self.end)
        audit.verify_all(self.out,self.root,['3.11'])

    def test_control(self):
        self.check()
        self.review.assert_called_once_with(self.cell)

    def test_early_probe(self):
        self.cell['offline_sealed_at']=10.1
        with self.assertRaisesRegex(ValueError,'chronology'):self.check()
        self.review.assert_not_called()

    def test_live_proxy(self):
        self.cell['proxy_removed_at']=11
        with self.assertRaisesRegex(ValueError,'chronology'):self.check()

    def test_residual(self):
        self.cell['network_retiring']['inspection']['Containers']={'proxy':{}}
        with self.assertRaisesRegex(ValueError,'network receipt'):self.check()

    def test_cancelled(self):
        self.end['decision']='cancelled'
        with self.assertRaisesRegex(ValueError,'release receipt'):self.check()

    def test_spliced(self):
        self.cap['executions'].reverse()
        with self.assertRaisesRegex(ValueError,'capture receipt'):self.check()

    def test_drift(self):
        self.review.side_effect=lambda c:c.update(injected=True)
        with self.assertRaisesRegex(ValueError,'review drift'):self.check()

    def test_tamper(self):
        self.cap['raw_sha256']='0'*64
        with self.assertRaisesRegex(ValueError,'capture receipt'):self.check()

    def test_missing_version(self):
        self.check()
        with self.assertRaisesRegex(ValueError,'cold inventory'):
            audit.verify_all(self.out,self.root,('3.11','3.12','3.13'))

    def test_cross_cell(self):
        versions=('3.11','3.12','3.13')
        for version in versions:
            (self.out/(version+'.json')).touch()
        for second in [(3,4,['one']),(1.9,4,['two'])]:
            with patch('cold_receipt.verify_one',side_effect=[(1,2,['one']),second]) as read:
                with self.assertRaisesRegex(ValueError,'cold reuse'):
                    audit.verify_all(self.out,self.root,versions)
                self.assertEqual(read.call_count,2)
