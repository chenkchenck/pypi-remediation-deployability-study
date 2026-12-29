"""Local empty disk marker and mocked lifecycle. No mount or Docker privileges."""
import sys,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
sys.path.append(str(Path(__file__).resolve().parents[1]))
import cell26
from cold_cell import Peers
from test_cold_cell import Engine

class Quarantine(unittest.TestCase):
    def test_unacknowledged(self):
        class Lost(Engine):
            def __call__(self,*args):
                if args[0]=='create':raise TimeoutError('missing id')
                return super().__call__(*args)
        e=Lost('a')
        v={}
        owners=Peers(v)
        with self.assertRaisesRegex(TimeoutError,'missing id'):owners.create(e,e.identity)
        owners.cleanup()
        self.assertEqual(e.calls,[])
        with self.assertRaisesRegex(RuntimeError,'quarantine'):cell26.require_removed(v)

    def test_disk_retention(self):
        for case in ('clean','missing','bridge','remove','unknown'):
            with self.subTest(case=case),tempfile.TemporaryDirectory() as folder:
                path=Path(folder)/'volume'
                path.mkdir()
                disk=path/'disk'
                disk.write_bytes(b'synthetic marker')
                v=dict(private_network=dict(removed=True))
                owners=Peers(v)
                a,b=Engine('a'),Engine('b')
                for e in (a,b):owners.register(e,e.identity,e.cid)
                if case=='missing':del v['private_network']['removed']
                if case=='bridge':v['private_network']['removed']=False
                if case=='unknown':v['pending_peer']=a.identity
                if case=='remove':
                    b.fail=True
                    with self.assertRaisesRegex(RuntimeError,'cleanup'):owners.cleanup()
                    self.assertFalse(a.alive)
                else:owners.cleanup()
                with patch('scope_binding.host_preflight'),patch('volume_guard.loop_device',return_value='loop'), \
                     patch('volume_guard.detached',return_value=True),patch.object(cell26,'cmd'), \
                     patch.object(cell26,'space',return_value=[1<<40,1<<30]),patch.object(cell26,'admission'), \
                     patch.object(cell26.tempfile,'mkdtemp',return_value=str(path)):
                    if case=='clean':
                        with cell26.allocated(v):pass
                        self.assertTrue(v['cleanup'])
                        self.assertFalse(path.exists())
                    else:
                        with self.assertRaisesRegex(RuntimeError,'quarantine'):
                            with cell26.allocated(v):pass
                        self.assertFalse(v['cleanup'])
                        self.assertEqual(disk.read_bytes(),b'synthetic marker')
