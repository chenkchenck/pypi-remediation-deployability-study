import unittest
from cleanup_gate import check

class MountGuard(unittest.TestCase):
    def test_mount_fail_closed(self):
        root='/var/tmp/stage2abcdefgh'
        disk='/var/tmp/stage2ABCDEFGH'
        for where in (root, disk):
            with self.subTest(where=where),self.assertRaisesRegex(ValueError,'mount remains'):
                check(None,None,None,root,disk,(where+'/mnt').encode())
        with self.assertRaisesRegex(ValueError,'mount evidence'):
            check(None,None,None,root,disk,b'')
        with self.assertRaisesRegex(ValueError,'mount evidence'):
            check(None,None,None,root,root,b'other')
        with self.assertRaisesRegex(ValueError,'scope'):
            check(None,None,None,root,'/var/tmp/',b'other')
