import sys,os,json,subprocess,unittest
from lineage import parent_of
from pathlib import Path
class Lineage(unittest.TestCase):
    def run_child(self,*flags):
        return subprocess.run([sys.executable,'-B','-S',__file__,*flags],text=True,capture_output=True,timeout=8)
    def test_live_pair(self):
        p=self.run_child('-id','a'*64)
        self.assertEqual(p.returncode,0,p.stderr)
        a,b=json.loads(p.stdout)
        self.assertEqual(a,b)
        self.assertEqual(a['cid'],'a'*64)
    def test_wrong_target(self):
        for flags,msg in [(('-id','b'*64),'shim target'),(('-id','a'*64,'--id','a'*64),'ambiguous shim id')]:
            p=self.run_child(*flags)
            self.assertNotEqual(p.returncode,0)
            self.assertIn('ValueError: '+msg,p.stderr)
    def test_dead(self):
        p=subprocess.Popen([sys.executable,'-IS','-c','pass'])
        p.wait()
        with self.assertRaises(ProcessLookupError):parent_of(p.pid,'a'*64)

if __name__=='__main__':
    cwd=Path(__file__).parent
    with subprocess.Popen([sys.executable,'-IS','-c','import sys;sys.stdin.read(1)'],stdin=subprocess.PIPE) as p:
        try:
            first=parent_of(p.pid,'a'*64)
            p.communicate(b'G',timeout=3)
            code="import os,json; from lineage import parent_of; print(json.dumps([os.getpid(),parent_of(os.getpid(),'a'*64)]))"
            pid,second=json.loads(subprocess.check_output([sys.executable,'-BS','-c',code],cwd=cwd,timeout=3))
            if pid==p.pid:raise ValueError('same pid')
            print(json.dumps([first,second]))
        finally:
            if p.poll() is None:p.kill()
