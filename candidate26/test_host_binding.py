import unittest
from host_binding import verify

class HostBinding(unittest.TestCase):
    def test_no_oom(self):
        row=dict(expected=137,exit=137,attached=137,oom=False,removed=True,absent=True,reader_exit=0,
            start_ns=1,bound_ns=2,released_ns=3,clean_ns=6,joined_ns=9,reader='BOUND 15\nFINAL 15 1 1 0 0 0 1 2 0 0 0 1 2 0 0 1 6 8 6 73 0 0 0 0 0\n',inode=73,
            binding='BOUND 15',before={'memory.peak':'4096'},page=4096)
        verify(row)
        verify(dict(row,expected=0,exit=0,attached=0))
        for key,value,why in [('oom',True,'exit'),('expected',0,'exit'),('bound_ns',4,'time'),
                              ('binding','BOUND 14','transcript'),('reader_exit',1,'cleanup'),
                              ('joined_ns',7,'free')]:
            with self.subTest(key=key),self.assertRaisesRegex(RuntimeError,why):verify(dict(row,**{key:value}))
        for index in range(25):
            parts=row['reader'].split()
            parts[3+index]='99' if index not in (6,7,12) else '0'
            with self.subTest(index=index),self.assertRaises(RuntimeError):
                verify(dict(row,reader=' '.join(parts[:2])+'\n'+' '.join(parts[2:])))
