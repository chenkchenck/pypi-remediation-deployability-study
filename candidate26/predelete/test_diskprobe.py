import sys,unittest,tempfile
from pathlib import Path
from unittest.mock import patch
sys.path.append(str(Path(__file__).resolve().parents[1]))
import diskprobe as d

class Disk(unittest.TestCase):
    def setUp(self):
        temp=tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.root=Path(temp.name)
        for k in d.CACHES:(self.root/k).mkdir()
        self.info=dict(Config=dict(User='65534:65534'),HostConfig=dict(Binds=d.bindings(self.root),
            CgroupParent='test',NetworkMode='none',ReadonlyRootfs=True,Privileged=False,CapAdd=None,CapDrop=['ALL'],
            IpcMode='none',SecurityOpt=['no-new-privileges']), Mounts=[
            dict(Source=str(self.root/k),Destination=v,RW=k in d.DEST,Propagation='rprivate',Type='bind')
            for k,v in (d.DEST|d.CACHES).items()])
        d.check_mounts(self.info,self.root)

    def test_substitution(self):
        for key,value in dict(Source='/etc',RW=False,Propagation='shared',Type='volume',Destination='/opt').items():
            mount=self.info['Mounts'][0]
            with patch.dict(mount,{key:value}),self.assertRaises(ValueError):
                d.check_mounts(self.info,self.root)

    def test_extra(self):
        self.info['HostConfig']['Binds'].append('/data:/data:rw')
        with self.assertRaisesRegex(ValueError,'bind list'):d.check_mounts(self.info,self.root)

    def test_loop(self):
        with patch.object(d,'loop_device',return_value='7:2'),self.assertRaisesRegex(ValueError,'volume changed'):
            d.check_paths(self.root,'7:1')

    def test_active(self):
        with tempfile.TemporaryDirectory() as td:
            folder=Path(td)/'stage2-volumes'
            folder.mkdir()
            (folder/'active.json').touch()
            with self.assertRaisesRegex(ValueError,'volume journal'):
                d.journal(Path(td),dict(volume_guard=dict(status='released',binding=dict(id='test')),cleanup=True,detached=True))

    def test_cache_and_import(self):
        self.info['Mounts'][3]['RW']=True
        with self.assertRaisesRegex(ValueError,'mount contract'):d.check_mounts(self.info,self.root)
        self.info['Mounts'][3]['RW']=False
        self.info['HostConfig']['Binds']=d.bindings(self.root,True)
        with self.assertRaisesRegex(ValueError,'mount contract'):d.check_mounts(self.info,self.root,True)
        self.info['Mounts'][1]['RW']=False
        d.check_mounts(self.info,self.root,True)

    def test_bootstrap(self):
        import subprocess
        script="print('released')"
        command=d.launch('image',script)[3:]
        info=dict(Config=dict(Image='image'),Path=command[0],Args=command[1:])
        self.assertEqual(d.attest(info,'image',script),command)
        with self.assertRaisesRegex(ValueError,'bootstrap command'):d.attest(info,'image','pass')
        command[0]=command[6]=sys.executable
        for token,rc,out in [(b'',125,b''),(b'X',125,b''),(b'G',0,b'released\n')]:
            proc=subprocess.run(command,input=token,capture_output=True,timeout=5)
            self.assertEqual((proc.returncode,proc.stdout),(rc,out))
