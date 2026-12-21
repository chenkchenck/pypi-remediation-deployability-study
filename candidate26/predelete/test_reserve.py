import os,sys,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.append(str(Path(__file__).resolve().parents[1]))
import diskprobe,closed

class Identity(unittest.TestCase):
    @patch.dict(os.environ, FIXTURE_PYTHON='3.11',GITHUB_RUN_ID='123',GITHUB_RUN_ATTEMPT='1',GITHUB_SHA='c'*40)
    def test_reserve(self):
        cell='1'*32
        v=dict(execution_id=cell,volume_guard=dict(binding=dict(execution=cell)),
               key=['synthetic-private','image','linux/amd64'],records=[],fingerprint=diskprobe.fingerprint)
        def reserve(name):return diskprobe.reserve(v,name,'image')
        r,rec=reserve('offline')
        self.assertEqual(r['execution_id'],rec['execution_id'])
        self.assertEqual(r['joined_cell'],cell)
        with self.assertRaisesRegex(ValueError,'stage reuse'):reserve('next')
        rec['removed']=True
        with self.assertRaisesRegex(ValueError,'stage reuse'):reserve('offline')
        with patch.object(diskprobe.uuid,'uuid4') as gen:
            gen.return_value.hex=r['execution_id']
            with self.assertRaisesRegex(ValueError,'stage reuse'):reserve('next')
        with self.assertRaisesRegex(ValueError,'proxy cell'):closed.begin(None,None,r,dict(cell='2'*32))
        with self.assertRaisesRegex(ValueError,'configuration'):diskprobe.reserve(v,'next','bad')
        v['execution_id']='2'*32
        with self.assertRaisesRegex(ValueError,'cell identity'):reserve('next')
