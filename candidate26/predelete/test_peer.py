import sys,os,hashlib,subprocess,tempfile,unittest
from pathlib import Path
from peer import observe_peer

SERVER="""import socket,sys
with socket.socket(socket.AF_UNIX,socket.SOCK_STREAM) as s:
    s.bind(sys.argv[1])
    s.listen(8)
    print('ready',flush=True)
    sys.stdin.read(1)
"""
class Peer(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base=Path(tmp.name).resolve()
        self.path=self.base/'containerd.sock'
        self.args=[sys.executable,'-IS','-c',SERVER,str(self.path)]
        binary=Path(sys.executable).resolve()
        self.pin=dict(sha=hashlib.sha256(binary.read_bytes()).hexdigest(),exe=str(binary),
                      argv_sha=hashlib.sha256(b''.join(os.fsencode(x)+b'\0' for x in self.args)).hexdigest())
        self.trace={}
        self.child=self.spawn()
    def spawn(self):
        p=subprocess.Popen(self.args,stdin=subprocess.PIPE,stdout=subprocess.PIPE,text=True)
        self.addCleanup(p.communicate,'X',timeout=3)
        self.assertEqual(p.stdout.readline(),'ready\n')
        return p
    def observe(self):
        return observe_peer(self.base,self.child,self.pin,os.getuid(),os.getgid(),self.trace)
    def test_stable(self):
        with self.observe():pass
        self.assertEqual(self.trace['before'],self.trace['after'])
        self.assertFalse(self.trace['production_eligible'])
    def test_replaced(self):
        with self.assertRaisesRegex(ValueError,'unexpected peer credentials'):
            with self.observe():
                self.path.unlink()
                self.spawn()
        self.assertNotIn('end',self.trace)
    def test_dead(self):
        with self.assertRaisesRegex(ValueError,'peer ended'):
            with self.observe():
                self.child.terminate()
                self.child.wait(timeout=3)
    def test_wrong_argv(self):
        self.pin['argv_sha']='a'*64
        with self.assertRaisesRegex(ValueError,'process pin'):
            with self.observe():self.fail()
    def test_returned_original(self):
        with self.assertRaisesRegex(ValueError,'socket event'):
            with self.observe():
                saved=self.path.rename(self.base/'old')
                self.spawn()
                self.path.unlink()
                saved.rename(self.path)
    def test_unrelated_output(self):
        with self.observe():
            (self.base/'diagnostic').write_text('ok')
        self.assertIn('end',self.trace)

    def test_sibling_attribute_diagnostic(self):
        with self.assertRaisesRegex(ValueError,'socket event'):
            with self.observe():
                file=self.base/'d.sock'
                file.touch()
                file.chmod(0o600)
        self.assertIn("mask=0x4 name=b'd.sock'",self.trace['watch_failure'])
        self.assertNotIn('end',self.trace)

    def test_separate_socket_parent(self):
        other=self.base/'runtime'
        other.mkdir()
        with self.observe():
            file=other/'d.sock'
            file.touch()
            file.chmod(0o600)
        self.assertIn('end',self.trace)
        with self.assertRaisesRegex(ValueError,'socket event'):
            self.trace={}
            with self.observe():
                self.path.chmod(0o600)
        self.assertNotIn('end',self.trace)

    def test_change_before_release_latches(self):
        released=[]
        with self.assertRaisesRegex(ValueError,'closed watch'):
            with self.observe() as check:
                old=self.path.stat().st_mode
                self.path.chmod(0o600)
                self.path.chmod(old)
                with self.assertRaisesRegex(ValueError,'socket event'):check('load')
                check('release')
                released.append(True)
        self.assertFalse(released)
        self.assertEqual(self.trace['failed_stage'],'load')
        self.assertNotIn('end',self.trace)

    def test_checkpoints(self):
        with self.observe() as check:
            check('create')
            check('release')
            check('removed')
        self.assertEqual([k for k,_ in self.trace['checks']],['create','release','removed','close'])
        with self.assertRaisesRegex(ValueError,'closed watch'):check('late')

    def test_live_and_serialized_evidence(self):
        import json
        with self.observe() as check:
            check('load')
        decoded=json.loads(json.dumps(self.trace))
        self.assertEqual(self.trace,decoded)
        decoded['before']['credentials'][0]+=1
        self.assertNotEqual(self.trace['before'],decoded['before'])

    def test_driver_initialization(self):
        import layout
        root=self.base/'stage2ABCDEFGH'
        root.mkdir(mode=0o700)
        path=root/'containerd.sock'
        path.touch()
        from peer import watch_socket
        with watch_socket(root,path) as drain:
            layout.select(root,'systemd')
            drain()
            self.assertEqual((root/'driver').stat().st_mode & 0o777,0o400)
            with self.assertRaises(FileExistsError):layout.select(root,'cgroupfs')
            (root/'driver').chmod(0o600)
            with self.assertRaisesRegex(ValueError,'socket event'):drain()
