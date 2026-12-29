import os,sys,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import Mock,patch
sys.path.append(str(Path(__file__).resolve().parents[1]))
from cold_schedule import ORDER
from cold_tail import admit,confirm,_scan
from cold_target import identity,NAME

class Tail(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name)
        d=self.root/'site'
        d.mkdir()
        self.origin=[d.stat().st_dev,d.stat().st_ino]
        volume=dict(synthetic=True,production_eligible=False,tail_attempt=dict(schedule='s',status='incomplete'),
                    pair_attempt=dict(status='sealed'),directories=dict(site=self.origin))
        self.s=SimpleNamespace(head=dict(python_version='3.12'),volume=volume,pin='s',cursor=6,
            handoff=SimpleNamespace(root=self.root,volume=volume,check=Mock()),ids={k:str(i) for i,k in enumerate(ORDER)})

    def test_scan(self):
        d=self.root/'site'
        def read():return _scan(self.root,self.origin,os.getuid())
        self.assertEqual(read(),dict(files={},dirs=[]))
        (d/'a').mkdir()
        (d/'a/b').write_bytes(b'x')
        self.assertEqual(read(),dict(files={'a/b':'eA=='},dirs=['a']))
        (d/'alias').symlink_to('a')
        with self.assertRaisesRegex(ValueError,'site member'):read()
        (d/'alias').unlink()
        os.link(d/'a/b',d/'link')
        with self.assertRaisesRegex(ValueError,'site member'):read()

    def test_admit(self):
        with patch('cold_tail.scan',return_value=dict(files={},dirs=[])):
            admit(self.root,self.s,ORDER[6])
            self.s.volume['pair_attempt']['status']='incomplete'
            with self.assertRaisesRegex(ValueError,'tail scope'):admit(self.root,self.s,ORDER[6])
            self.s.volume['pair_attempt']['status']='sealed'
            self.s.handoff.check.side_effect=ValueError('lost seal')
            with self.assertRaisesRegex(ValueError,'lost seal'):admit(self.root,self.s,ORDER[6])

    def test_retained(self):
        data=dict(files={'consumer.py':'x'},dirs=[])
        outputs=['VERIFIED_ARTIFACT_SHA256='+identity()['artifact_sha256']+'\nINSTALLED_ARTIFACT_FILE='+NAME,
                 'IMPORT_SMOKE_MODULES=consumer','evidence_archival_ready']
        for i,stdout in enumerate(outputs,7):
            row=dict(stage=ORDER[i],execution_id=str(i),removed=True,state=dict(ExitCode=0,OOMKilled=False),stdout=stdout)
            self.s.cursor=i
            if i>7:
                with patch('cold_tail.installed',return_value={}):
                    with self.assertRaisesRegex(ValueError,'prelaunch drift'):admit(self.root,self.s,ORDER[i])
            self.s.cursor+=1
            with patch('cold_tail.installed',return_value=data):
                confirm(self.root,self.s,row)
            if i==7:pin=row['site_sha256']
            else:self.assertEqual(pin,row['site_sha256'])
        with patch('cold_tail.installed',return_value={}):
            with self.assertRaisesRegex(ValueError,'installed site changed'):confirm(self.root,self.s,row)

    def test_progression(self):
        import trial,json
        from index_evidence import digest
        from cold_schedule import canonical
        for failure in ('probe','archive',None):
            with self.subTest(failure=failure):
                v=self.s.volume
                v.pop('tail_attempt',None)
                self.s.cursor=6
                self.s.verify=Mock()
                self.s.argv={k:['image',k] for k in ORDER}
                self.s.head['image']='image'
                self.s.retired=[]
                retained={}
                trace=[]
                def persist(name):
                    raw=canonical(dict(stage=name,site_sha256='d'*64))
                    (self.root/(name+'.json')).write_bytes(raw)
                    return raw
                def retire(raw,read):
                    self.s.retired.append((None,digest(raw),{'at':1}))
                self.s.retire=retire
                for name in ORDER[:6]:
                    retained[name]=persist(name)
                    retire(retained[name],None)
                def stage(name,script,*args,**kwargs):
                    self.assertEqual(name,ORDER[self.s.cursor])
                    self.assertEqual(script,[name])
                    self.assertIs(kwargs['schedule'],self.s)
                    trace.append(name)
                    if failure=='probe':raise ValueError('probe failed')
                    self.s.cursor+=1
                    raw=persist(name)
                    if failure=='archive' and name==ORDER[-1]:
                        (self.root/(ORDER[0]+'.json')).write_bytes(b'changed')
                    return raw
                def run():
                    return trial.cold_completion(self.s,self.root,None,None,Mock(),[],None,retained)
                with patch.object(trial,'out',self.root),patch.object(trial,'trial',stage):
                    if failure:
                        with self.assertRaisesRegex(ValueError,'probe failed|tail receipt drift'):run()
                        self.assertEqual(v['tail_attempt']['status'],'incomplete')
                        if failure=='probe':self.assertEqual(trace,[ORDER[6]])
                    else:
                        run()
                        self.assertEqual(v['tail_attempt']['status'],'retired')
                        self.assertFalse(v['tail_attempt']['production_eligible'])
                        self.assertEqual(trace,ORDER[6:])
                    with self.assertRaisesRegex(ValueError,'tail order|tail receipt drift'):run()
