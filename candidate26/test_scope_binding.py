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

class HostAdmission(unittest.TestCase):
    mount='123 1 0:24 / /sys/fs/cgroup rw - cgroup2 cgroup rw,nsdelegate'

    def test_supported_prerequisite(self):
        from unittest.mock import patch
        from scope_binding import host_preflight
        record={}
        with patch('runtime26.cmd',return_value='systemd 2 6.14'),patch('scope26.hierarchy',return_value=self.mount):
            host_preflight(record)
        self.assertEqual(record,dict(host_preflight=dict(status='supported_backend',
            docker='systemd 2 6.14',mount=self.mount)))

    def test_no_disk_on_incompatible_host(self):
        from unittest.mock import patch
        from cell26 import allocated
        for driver in ('none 2 6.18.64','systemd 1 6.14','cgroupfs 2 6.18','systemd 2',''):
            row={'host_preflight':dict(status='supported_backend')}
            with self.subTest(driver=driver),patch('runtime26.cmd',return_value=driver), \
                 patch('scope26.hierarchy',return_value=self.mount),patch('cell26.tempfile.mkdtemp') as disk:
                with self.assertRaisesRegex(ValueError,'unsupported Docker cgroup backend'):
                    with allocated(row):self.fail('entered')
                disk.assert_not_called()
                self.assertEqual(row['host_preflight']['status'],'incomplete')
                self.assertEqual(row['host_preflight']['docker'],driver)

    def test_persisted_host(self):
        from scope_binding import verify_cell_host
        cell=dict(host_preflight=dict(status='supported_backend',docker='systemd 2 6.14',mount=self.mount),
                  records=[dict(hierarchy=self.mount,parent_watch=dict(before=dict(mount=self.mount))) for _ in range(9)])
        verify_cell_host(cell)
        cell['records'][-1]['parent_watch']['before']['mount']=self.mount.replace('123','124')
        with self.assertRaisesRegex(ValueError,'host hierarchy drift'):verify_cell_host(cell)
        cell['host_preflight']['docker']='none 2 6.18.64'
        with self.assertRaisesRegex(ValueError,'unsupported Docker'):verify_cell_host(cell)

class PrivatePreflight(unittest.TestCase):
    def test_private_daemon_only(self):
        import os,stat
        from unittest.mock import patch
        from types import SimpleNamespace
        from scope_binding import host_preflight,check_host
        base='/var/tmp/stage2abcdefgh'
        r=dict(synthetic=True,production_eligible=False,key=['synthetic-private','image','linux/amd64'])
        with patch('scope_binding.__file__',base+'/scope_binding.py'),patch('os.getuid',return_value=0),patch.dict(os.environ,dict(GITHUB_JOB='trial',RUNNER_TEMP=base+'/out')),patch('pathlib.Path.resolve',lambda p,**kw:p),patch('pathlib.Path.lstat',return_value=SimpleNamespace(st_uid=0,st_mode=stat.S_IFSOCK)),patch('scope26.hierarchy',return_value='test'),patch('runtime26.cmd',return_value='cgroupfs 2 '+os.uname().release) as cmd:
            host_preflight(r)
            self.assertEqual(cmd.call_args.args[1],'--host=unix://'+base+'/runtime/d.sock')
            with self.assertRaisesRegex(ValueError,'unsupported Docker'):check_host(r['host_preflight'])
            cmd.return_value='systemd 2 '+os.uname().release
            with self.assertRaisesRegex(ValueError,'private backend'):host_preflight(r)
            with self.assertRaisesRegex(ValueError,'private fixture'):host_preflight(dict(r,production_eligible=True))
