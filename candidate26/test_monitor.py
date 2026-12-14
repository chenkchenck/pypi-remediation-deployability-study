import json,stat,unittest
from pathlib import Path
from validate import verify_member,verify_state,verify

class Monitor(unittest.TestCase):
    def test_member(self):
        verify_member('ok.json',stat.S_IFREG)
        for n,m in [('../x.json',0),('/a.json',0),('link.json',stat.S_IFLNK)]:
            with self.assertRaisesRegex(ValueError,'unsafe path'):verify_member(n,m)
    def test_tampering(self):
        with self.assertRaisesRegex(ValueError,'archive digest'):
            list(verify(Path(__file__),'0'*64))
    def test_monitor(self):
        sample=dict(event='start',free=99,ifree=20,inodes=1024,bytes=100,mount='nodev,nosuid - ext4 ',
                    cgroup={'pids.max':'32','memory.max':'134217728'})
        state=dict(Running=False,Pid=0,OOMKilled=False,ExitCode=0)
        record=dict(state=state,stage='normal',cleanup=True,host_before=[99,20],recovered=[99,20],stdout=json.dumps(sample))
        verify_state(record)
        for change,reason in [(dict(cleanup=False),'cleanup'),(dict(state=dict(state,Pid=5)),'residual'),
                (dict(state=dict(state,OOMKilled=True)),'OOM mismatch'),
                (dict(stdout=json.dumps(dict(sample,free=555))),'forged metrics')]:
            with self.assertRaisesRegex(ValueError,reason):verify_state(dict(record,**change))
