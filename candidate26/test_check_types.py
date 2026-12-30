import struct,unittest
from check_types import compare
class Abi(unittest.TestCase):
    def test_projection(self):
        offsets={'mem_cgroup':0,'pids_cgroup':0}
        x=struct.pack('<11Q',0,128,224,232,0,16,24,8,32,48,56)
        self.assertEqual(compare(x,x,offsets)['oom_kill'],232)
        for a,b,expected in [(x,x[:-1],'ABI'),(x,x[::-1],'ABI'),(x[:-1],x[:-1],'ABI')]:
            with self.assertRaisesRegex(RuntimeError,expected):compare(a,b,offsets)
        with self.assertRaisesRegex(RuntimeError,'CSS'):compare(x,x,dict(offsets,pids_cgroup=8))
        for item,value in [(3,240),(1,127),(5,65536),(6,16)]:
            y=bytearray(x)
            struct.pack_into('<Q',y,8*item,value)
            with self.assertRaisesRegex(RuntimeError,'counter'):compare(y,y,offsets)

    def test_old_probe_is_disabled(self):
        from observe_fixture import main
        with self.assertRaisesRegex(RuntimeError,'ambiguous PID'):
            main({})
