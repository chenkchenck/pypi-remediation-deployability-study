import unittest
from pathlib import Path
from layer_trial import mount_identity,inner

class Layers(unittest.TestCase):
    def test_identity(self):
        line='30 12 7:1 / /fresh/data rw,nosuid,nodev - ext4 /dev/loop1 rw'
        def verify(rows):return mount_identity(rows,Path('/fresh/data'),'7:1')
        self.assertEqual(verify([line]),line)
        for changed in [[],[line,line],[line,line.replace('data','data/left')],[line.replace('7:1','7:2')],
                        [line.replace('ext4','tmpfs')],[line.replace('nosuid','exec')],[line.replace('rw','rw,noexec')]]:
            with self.subTest(changed=changed),self.assertRaises(ValueError):verify(changed)
    def test_reject_out_of_scope(self):
        with self.assertRaises(ValueError):inner(Path('/tmp'),None,None)
