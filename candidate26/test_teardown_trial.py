import unittest
from teardown_trial import check

def fixture():
    def live(n):
        return {'pids.max':'1\n','pids.current':'1\n','pids.events':f'max {n}\n',
                'pids.events.local':f'max {n}\n','memory.max':'134217728\n','memory.peak':'4096\n'}
    return dict(mode='control',removed=True,absent=True,exit=0,reader_exit=0,oom=False,page=4096,
                before=live(0),after=live(1),reader='BOUND 25\nFINAL 25 1 1 1 1 1 1 2 0 0 0 1 2 0 0 1 100 102\n')
class Teardown(unittest.TestCase):
    def test_callbacks(self):
        row=fixture()
        check(row)
        for i in range(11):
            words=row['reader'].split()
            words[i+3]='0' if i<8 else '1'
            with self.subTest(i=i),self.assertRaises(RuntimeError):
                check(dict(row,reader=' '.join(words[:2])+'\n'+' '.join(words[2:])))
    def test_positive_oom_and_delayed_release(self):
        row=fixture()
        row.update(mode='oom',oom=True,exit=137,
                   reader='BOUND 25\nFINAL 25 1 1 1 1 1 1 2 2 1 0 1 2 2 1 1 100 102\n')
        check(row)
        for i in (6,8,9,11,12,13,14,16,17):
            words=row['reader'].split()
            words[i+3]='0'
            with self.subTest(i=i),self.assertRaises(RuntimeError):
                check(dict(row,reader=' '.join(words[:2])+'\n'+' '.join(words[2:])))
        with self.assertRaisesRegex(RuntimeError,'teardown'):check(dict(row,oom=False))
    def test_live(self):
        for key in ('before','after'):
            for k in ('pids.events','pids.events.local','memory.peak'):
                row=fixture()
                row[key][k]='65536\n'
                with self.subTest(key=key,k=k),self.assertRaises(RuntimeError):check(row)
    def test_cleanup(self):
        for k,v in dict(removed=False,absent=False,exit=137,oom=True,reader_exit=-8,reader='').items():
            with self.subTest(k=k),self.assertRaises(RuntimeError):check(dict(fixture(),**{k:v}))
