import os,socket,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import backend

class Backend(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.endpoint=self.root/'containerd.sock'
    def test_default_and_duplicate(self):
        msg='msg="Creating a containerd client" address='
        data=msg+str(self.endpoint)
        backend.verify_log(data,self.endpoint)
        for bad in ('',msg+'/run/containerd/containerd.sock',data+'\n'+data,data+' address=/other'):
            with self.assertRaisesRegex(ValueError,'backend address'):
                backend.verify_log(bad,self.endpoint)
    def test_missing_alias_and_regular(self):
        with self.assertRaises(FileNotFoundError):backend.checked(self.root,os.getuid())
        self.endpoint.symlink_to(self.root/'missing')
        with self.assertRaisesRegex(ValueError,'private socket'):backend.checked(self.root,os.getuid())
        self.endpoint.unlink()
        self.endpoint.touch()
        with self.assertRaisesRegex(ValueError,'private socket'):backend.checked(self.root,os.getuid())
    def test_socket_alone_cannot_authorize(self):
        with socket.socket(socket.AF_UNIX) as s:
            s.bind(str(self.endpoint))
            args=backend.checked(self.root,os.getuid())
            self.assertEqual(args[0],'--containerd='+str(self.endpoint))
            with patch.object(backend,'flags',return_value=args):
                with self.assertRaisesRegex(PermissionError,'provenance'):backend.launch_flags(self.root)
