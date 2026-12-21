import sys,unittest,tempfile
from pathlib import Path
from unittest.mock import patch
sys.path.append(str(Path(__file__).resolve().parents[1]))
import diskprobe as d

class Disk(unittest.TestCase):
    def setUp(self):
        self.root=Path('/scratch/fs')
        self.info=dict(Config=dict(User='65534:65534'),HostConfig=dict(Binds=d.bindings(self.root),
            CgroupParent='test',NetworkMode='none',ReadonlyRootfs=True,Privileged=False,CapAdd=None,CapDrop=['ALL'],
            IpcMode='none',SecurityOpt=['no-new-privileges']), Mounts=[
            dict(Source=str(self.root/k),Destination=v,RW=True,Propagation='rprivate',Type='bind')
            for k,v in d.DEST.items()])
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
