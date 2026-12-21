import unittest
from scope_binding import Scope

class ScopeTest(unittest.TestCase):
    def test_layout_and_aliases(self):
        cid='d'*64
        for driver,parent in [('systemd','study'+'c'*32+'.slice'),('cgroupfs','stage2ABCDEFGH')]:
            s=Scope(driver,parent)
            name='docker-'+cid+'.scope' if driver=='systemd' else cid
            prefix='0::/'+parent+'/'
            self.assertEqual(s.bind(cid,prefix+name,15),(driver,parent,cid,15))
            for invalid in (cid[:-1],'../'+cid,cid.upper(),cid+'/'):
                with self.assertRaisesRegex(ValueError,'container id'):s.path(invalid)
            for invalid in (True,0,-1,'15'):
                with self.assertRaisesRegex(ValueError,'inode'):s.bind(cid,prefix+name,invalid)
            with self.assertRaisesRegex(ValueError,'membership'):s.bind(cid,prefix+'../'+name,15)
            with self.assertRaisesRegex(ValueError,'namespace'):
                Scope('systemd' if driver=='cgroupfs' else 'cgroupfs',parent)
