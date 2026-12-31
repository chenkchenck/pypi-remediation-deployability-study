import unittest
from teardown_trial import check

def fixture():
    def live(n):
        return {'pids.max':'1\n','pids.current':'1\n','pids.events':f'max {n}\n',
                'pids.events.local':f'max {n}\n','memory.max':'134217728\n','memory.peak':'4096\n'}
    return dict(mode='control',removed=True,absent=True,exit=0,reader_exit=0,oom=False,page=4096,inode=73,
                before=live(0),after=live(1),reader='BOUND 25\nFINAL 25 1 1 1 1 1 1 2 0 0 0 1 2 0 0 1 100 102 101 73 0 0 0 0 0\n')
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
                   reader='BOUND 25\nFINAL 25 1 1 1 1 1 1 2 2 1 0 1 2 2 1 1 100 102 101 73 0 0 0 0 0\n')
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

class AsyncBinding(unittest.TestCase):
    def test_order(self):
        from teardown_trial import ordered
        import copy
        cases=[]
        for i,mode in enumerate(['control','control','oom']):
            t=i*10
            cases.append(dict(mode=mode,id=str(i),inode=i+1,execution_id=str(i),
                binding=f'BOUND {i+1}',reader=f'BOUND {i+1}\nFINAL {i+1} 1 1 1 1 1 1 2 0 0 0 1 2 0 0 1 {t+4} 35 {t+5} {i+1} 0 0 0 0 0',
                start_ns=t+1,bound_ns=t+2,released_ns=t+3,clean_ns=t+4,
                joined_ns=40-i,removed=True,absent=True,reader_exit=0,
                mount='a',image='b',image_id='c'))
        ordered(cases)
        for k in ('id','inode','execution_id','binding'):
            bad=copy.deepcopy(cases)
            bad[1][k]=bad[0][k]
            with self.assertRaisesRegex(RuntimeError,'reused'):ordered(bad)
        for key,val,why in [('reader',cases[0]['reader'],'substitution'),('start_ns',3,'overlap'),
                            ('joined_ns',13,'overlap'),('image','other','baseline'),
                            ('removed',False,'cleanup'),('reader_exit',1,'cleanup')]:
            bad=copy.deepcopy(cases)
            bad[1][key]=val
            with self.assertRaisesRegex(RuntimeError,why):ordered(bad)
        with self.assertRaisesRegex(RuntimeError,'plan'):ordered(cases[:-1])
        bad=copy.deepcopy(cases)
        for k in ('reader','binding'):
            bad[0][k],bad[1][k]=bad[1][k],bad[0][k]
        with self.assertRaisesRegex(RuntimeError,'callback window'):ordered(bad)
        for index,value in ((16,3),(17,41),(17,0),(6,0)):
            bad=copy.deepcopy(cases)
            field=bad[0]['reader'].split()
            field[index+3]=str(value)
            bad[0]['reader']=' '.join(field[:2])+'\n'+' '.join(field[2:])
            with self.assertRaisesRegex(RuntimeError,'callback window'):ordered(bad)

class ReaderLifetime(unittest.TestCase):
    def test_delayed_join_is_not_observation_time(self):
        from teardown_trial import reader_window
        row=fixture()
        row.update(reader_raw=row['reader'].replace('FINAL','WINDOW 5 103 104\nFINAL'),
                   binding='BOUND 25',bound_ns=10,joined_ns=1000000)
        window,text=reader_window(row)
        self.assertEqual(text,row['reader'])
        self.assertEqual(window['detached_ns'],104)
        for stamp in ['5 99 101','11 103 104','5 105 104','5 103 1000001','5 103']:
            with self.subTest(stamp=stamp),self.assertRaises(RuntimeError):
                reader_window(dict(row,reader_raw=row['reader_raw'].replace('5 103 104',stamp)))
