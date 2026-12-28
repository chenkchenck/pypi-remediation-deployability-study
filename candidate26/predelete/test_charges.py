from snapshot import charge_review,charge_point
import copy,unittest,tempfile
from pathlib import Path

class Charges(unittest.TestCase):
    def test_local_and_missing(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)
            for k,v in [('memory.current','1'),('memory.peak','2'),
                        ('cgroup.stat','nr_descendants 0\nnr_dying_descendants 0'),
                        ('memory.stat','anon 1\nfile 0\nkernel 0')]:
                (p/k).write_text(v+'\n')
            def check(a,files):
                return charge_review(a,a['group'],0,a['end']+1,files)
            point=charge_point(p)
            files={}
            self.assertIsNone(check(point,files)['memory.stat.local'])
            (p/'memory.stat.local').write_text('anon 0\nfile 0\nkernel 1\n')
            a=charge_point(p)
            with self.assertRaisesRegex(ValueError,'replacement'):check(a,files)
            self.assertEqual(check(a,{})['memory.stat.local']['kernel'],1)
            for index,value,reason in [(1,'0\n','rollback'),(2,'nr_descendants 0\n','fields'),(3,'file 0\nfile 0\n','field')]:
                b=copy.deepcopy(a)
                b['reads'][index][2]=value
                with self.assertRaisesRegex(ValueError,reason):check(b,{})
            a['reads'].pop()
            with self.assertRaisesRegex(ValueError,'coverage'):check(a,{})
