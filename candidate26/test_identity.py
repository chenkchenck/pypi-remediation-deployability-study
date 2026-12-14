import copy,hashlib,json,unittest,zipfile,tempfile
from pathlib import Path
from validate import verify
from runtime26 import base
class Binding(unittest.TestCase):
    def test_signed_digest_does_not_replace_internal_checks(self):
        uid=hashlib.sha256(b'3.11:pids:0').hexdigest()[:32]
        cid='a'*64
        m={'memory.max':'134217728','memory.peak':'1','pids.max':'32','pids.current':'32',
           'cpu.max':'100000 100000','pids.events':'max 1','memory.events':'oom_kill 0','cpu.stat':'usage_usec 1'}
        sample=dict(free=80,ifree=1000,inodes=1024,bytes=100,mount='nodev,nosuid - ext4 ',cgroup=m)
        good=dict(commit='1'*40,run_id='555',attempt='1',key=['synthetic-'+uid,'3.11','linux/amd64'],
                  execution_id=uid,stage='pids',container=cid,cgroup='/docker-'+cid+'.scope',
                  image=json.loads((base.parent/'audit25/images.json').read_bytes())['3.11'],
                  fingerprint=hashlib.sha256((base/'config.json').read_bytes()).hexdigest(),
                  state=dict(Running=False,Pid=0,ExitCode=0,OOMKilled=False),cleanup=True,removed=True,
                  samples=[dict(metrics=m)],host_before=[80,1000],recovered=[80,1000],stdout=json.dumps(sample))
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'x.zip'
            def run(r):
                with zipfile.ZipFile(p,'w') as z:z.writestr(uid+'.json',json.dumps(r))
                return list(verify(p,hashlib.sha256(p.read_bytes()).hexdigest(),'1'*40,'555','1'))
            self.assertEqual(run(good),[good])
            for k,reason in [('commit','run binding'),('run_id','run binding'),('attempt','run binding'),
                             ('image','image binding'),('fingerprint','fingerprint'),('cgroup','cgroup identity')]:
                with self.subTest(k=k),self.assertRaisesRegex(ValueError,reason):run(dict(good,**{k:'other'}))
            with self.assertRaisesRegex(ValueError,'PID event'):run(dict(good,samples=[dict(metrics=dict(m,**{'pids.events':'max 0'}))]))
            with self.assertRaisesRegex(ValueError,'missing host'):run(dict(good,samples=[]))
