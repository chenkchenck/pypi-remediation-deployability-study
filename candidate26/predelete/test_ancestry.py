"""Three distinct child processes, private transient Unix socket, no daemon."""
import sys,os,subprocess as sp,hashlib,tempfile,json,unittest
from pathlib import Path
sys.path.insert(0,str(Path(__file__).resolve().parent))
from ancestry import correlate
from peer import observe_peer
CID='c'*64
HERE=Path(__file__).resolve().parent
def cmd(mode):
    return [sys.executable,'-IS',str(HERE/'test_ancestry.py'),mode,'-id',CID]
def argv_sha(args):
    return hashlib.sha256(b''.join(os.fsencode(a)+b'\0' for a in args)).hexdigest()
def fixture():
    sys.path.insert(0,str(HERE))
    mode=sys.argv[1]
    if mode=='manager':
        import socket
        with socket.socket(socket.AF_UNIX) as s:
            s.bind('containerd.sock')
            s.listen(4)
            print('ready',flush=True)
            if sys.stdin.readline().strip()=='go':
                sp.run(cmd('shim'),check=True,timeout=5)
                print('done',flush=True)
            sys.stdin.readline()
    elif mode=='shim':
        sp.run(cmd('observer'),check=True,timeout=3)
    elif mode=='observer':
        from journal import record
        base=Path.cwd()
        if base.parent!=Path(tempfile.gettempdir()).resolve() or not (base/'expected').is_file():
            raise RuntimeError('scope')
        record(base,base/'scope'/CID,['delete','--force',CID],sys.executable,
               lambda:0,__import__('time').monotonic_ns())

class Origin(unittest.TestCase):
    def test_process_tree(self):
        with tempfile.TemporaryDirectory() as d:
            base=Path(d).resolve()
            (base/'expected').write_text(CID)
            (base/'out'/CID/'1').mkdir(parents=True)
            scope=base/'scope'
            scope.mkdir()
            binary=Path(sys.executable).resolve()
            sha=hashlib.sha256(binary.read_bytes()).hexdigest()
            pin=dict(sha=sha,exe=str(binary),argv_sha=argv_sha(cmd('manager')))
            expected=dict(pin,argv_sha=argv_sha(cmd('shim')),cid=CID,prefix=[],runtime=sha,
                          parent=[scope.stat().st_dev,scope.stat().st_ino],
                          boot=Path('/proc/sys/kernel/random/boot_id').read_text().strip())
            trace={}
            with sp.Popen(cmd('manager'),cwd=base,stdin=sp.PIPE,stdout=sp.PIPE,text=True) as child:
                try:
                    self.assertEqual(child.stdout.readline(),'ready\n')
                    with observe_peer(base,child,pin,os.getuid(),os.getgid(),trace):
                        child.stdin.write('go\n')
                        child.stdin.flush()
                        self.assertEqual(child.stdout.readline(),'done\n')
                    child.communicate('stop\n',timeout=3)
                finally:
                    if child.poll() is None:child.kill()
            path=base/'out'/CID/'2'
            a,b=[json.loads((path/k).read_bytes()) for k in ('entry','result')]
            self.assertEqual(correlate(trace,a,b,expected),correlate(json.loads(json.dumps(trace)),a,b,expected))
            self.assertEqual(correlate(trace,a,b,expected),
                dict(manager_linked=True,production_eligible=False,terminal='INCONCLUSIVE'))
            for key in ('watch_failure','failed_stage'):
                with self.assertRaisesRegex(ValueError,'watch incomplete'):
                    correlate(dict(trace,**{key:'lost'}),a,b,expected)
            for key,bad,msg in [('manager_pid',child.pid+1,'wrong manager'),('manager',{},'wrong manager'),
                                 ('begin',0,'outside observation')]:
                with self.assertRaisesRegex(ValueError,msg):
                    correlate(trace,dict(a,origin=dict(a['origin'],**{key:bad})),b,expected)
            with self.assertRaisesRegex(ValueError,'cleanup identity'):
                correlate(trace,a,b,dict(expected,argv_sha=argv_sha(cmd('manager'))))
            with self.assertRaisesRegex(ValueError,'cleanup result'):
                correlate(trace,a,dict(b,rc=1),expected)

if __name__=='__main__':fixture()
