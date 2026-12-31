"""Synthetic host phases. No sockets, no upstream calls, no production grant."""
from pathlib import Path
import tempfile,unittest
from unittest.mock import patch
import isolated_transfer as transfer
from cold_sidecar import manifest

class PairClock(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.control=Path(tmp.name)
        self.requests=self.control/'requests'
        self.replies=self.control/'replies'
        self.requests.mkdir()
        self.replies.mkdir()
        self.clock=0
        self.seen=[]
    def run_pair(self,version,arrivals,close):
        cell='a'*32
        ids=[dict(target_id='synthetic-'+cell,run_id='1',execution_id=k*32,stage=name,python_version=version)
             for k,name in zip('bc',['dependency_resolution','dependency_acquisition'])]
        doc=manifest(cell,ids)
        raw=transfer.canonical(doc)
        pin=transfer.digest(raw)
        (self.control/'control.json').write_bytes(raw)
        def sleep(_):
            step=len(self.seen)
            if step==3:
                self.clock=close
                (self.control/'shutdown').write_bytes(transfer.canonical(dict(manifest=pin,action='stop')))
            elif self.clock+1<arrival(step):
                self.clock+=1
            else:
                self.clock=arrival(step)
                (self.requests/str(step)).write_text('scheduled')
        def arrival(step):return arrivals[step]
        def answer(requests,replies,context,received,i,transport):
            self.assertEqual(received,doc)
            self.seen.append((i,self.clock,transfer.transfer_phase(version,i)))
            (replies/(str(i)+'.done')).write_bytes(b'fixture')
        with patch.object(transfer.time,'monotonic',side_effect=lambda:self.clock), \
             patch.object(transfer.time,'sleep',side_effect=sleep), \
             patch.object(transfer,'serve_one',side_effect=answer):
            transfer.supervised_upstream(self.requests,self.replies,self.control,pin)
    def test_stage_crossing(self):
        self.run_pair('3.13',[5,10,341],365)
        self.assertEqual(self.seen,[(0,5,0),(1,10,0),(2,341,1)])
    def test_same_stage(self):
        self.run_pair('3.12',[5,10,165],365)
        self.assertEqual([v[2] for v in self.seen],[0,0,0])
    def test_late_stop(self):
        with self.assertRaisesRegex(TimeoutError,'proxy shutdown'):
            self.run_pair('3.11',[1,2,3],601)
    def test_worker_startup(self):
        self.run_pair('3.11',[182,183,184],410)
        self.assertEqual(len(self.seen),3)
    def test_no_reset_on_late_resolution(self):
        with self.assertRaisesRegex(TimeoutError,'missing transfer step'):
            self.run_pair('3.12',[220,390,420],450)
        self.assertEqual(len(self.seen),2)
        self.assertFalse((self.replies/'complete').exists())
    def test_no_reset_on_late_acquisition(self):
        with self.assertRaisesRegex(TimeoutError,'missing transfer step'):
            self.run_pair('3.13',[305,409,600],601)
        self.assertEqual(len(self.seen),2)
        self.assertFalse((self.replies/'complete').exists())
    def test_shutdown_at_cutoff(self):
        with self.assertRaisesRegex(TimeoutError,'proxy shutdown'):
            self.run_pair('3.13',[15,70,341],600)
    def test_private_shutdown(self):
        pin=transfer.digest(b'pair')
        (self.control/'control.json').write_bytes(b'pair')
        (self.control/'shutdown').write_bytes(transfer.canonical(dict(manifest=pin,action='stop')))
        with patch.object(transfer.time,'monotonic',return_value=605):
            with self.assertRaisesRegex(TimeoutError,'proxy shutdown'):
                transfer.wait_shutdown(self.control,pin,pair_start=5)
