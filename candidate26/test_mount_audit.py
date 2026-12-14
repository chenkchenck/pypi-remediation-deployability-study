import unittest
from mount_audit import validate


class Namespace(unittest.TestCase):
    def setUp(self):
        paths={'/':'ro','/sys':'ro','/sys/fs/cgroup':'ro','/tmp':'rw','/dev/mqueue':'ro',
               '/mnt/stage2_report':'rw','/mnt/site':'rw'}
        self.record=dict(uid=65534,gid=65534,cap='0',no_new_privs='1',seccomp='2',
                         mount_ns='mnt:[1]',init_ns='mnt:[1]',
                         lines=[f'1 2 0:1 / {p} {m},nosuid,nodev,noexec - ext4 disk rw' for p,m in paths.items()],
                         writable={p:m=='rw' for p,m in paths.items()})

    def test_identity(self):
        validate(self.record,'metadata_verification')
        for change in (dict(cap='1'),dict(uid=0),dict(seccomp='0'),dict(init_ns='other')):
            with self.assertRaisesRegex(ValueError,'namespace'):
                validate(dict(self.record,**change),'metadata_verification')

    def test_import(self):
        with self.assertRaisesRegex(ValueError,'volume mount'):
            validate(self.record,'import_smoke_test')

    def test_extra(self):
        self.record['lines'].append('8 2 0:1 / /extra rw - ext4 disk rw')
        self.record['writable']['/extra']=True
        with self.assertRaisesRegex(ValueError,'unexpected writable'):
            validate(self.record,'metadata_verification')

    def test_message_queue(self):
        self.record['writable']['/dev/mqueue']=True
        with self.assertRaisesRegex(ValueError,'message queue'):
            validate(self.record,'metadata_verification')
