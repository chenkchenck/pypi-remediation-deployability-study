import unittest,json
from unittest.mock import patch,Mock
from cell26 import retain_exit

class Capture(unittest.TestCase):
    def setUp(self):
        self.info=dict(Id='id',Config={'Image':'frozen'},Image='digest',Mounts=[],
            State=dict(Running=False,Pid=0,Status='exited',Error='',Paused=False,Restarting=False,Dead=False,StartedAt='2026-01-01T00:00:00Z',FinishedAt='2026-01-01T00:00:01Z',ExitCode=137,OOMKilled=False))

    def capture(self):
        r=dict(image='frozen',measurement='INCONCLUSIVE')
        with patch('cell26.cmd',return_value=json.dumps([self.info])),patch('cell26.sp.run',return_value=Mock(stdout=b'\xff',stderr=b'')):
            retain_exit('id',r)
        return r

    def test_raw(self):
        r=self.capture()
        self.assertEqual(r['stdout_b64'],'/w==')
        self.assertEqual(r['measurement'],'INCONCLUSIVE')
        self.assertFalse(r['state']['OOMKilled'])

    def test_live(self):
        self.info['State']['Running']=True
        with self.assertRaisesRegex(RuntimeError,'confirmed'):self.capture()

    def test_wrong(self):
        self.info['Id']='other'
        with self.assertRaisesRegex(RuntimeError,'identity'):self.capture()
