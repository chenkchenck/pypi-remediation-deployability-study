import unittest
from docker_exit import match,verified

class Terminal(unittest.TestCase):
    def setUp(self):
        self.state=dict(Status='exited',Running=False,Paused=False,Restarting=False,Dead=False,
            Pid=0,Error='',ExitCode=137,OOMKilled=False,
            StartedAt='2026-01-01T00:00:00.000000001Z',FinishedAt='2026-01-01T00:00:00.000000002Z')
        self.info=dict(State=self.state,Id='cid',Config=dict(Image='fixed'))
        self.r=dict(image='fixed',attach_status=137)

    def test_nanos(self):
        self.assertIs(match(self.info,'cid',self.r)['OOMKilled'],False)

    def test_exit(self):
        for key in self.state:
            with self.subTest(missing=key),self.assertRaises((ValueError,RuntimeError)):
                match(dict(self.info,State={k:v for k,v in self.state.items() if k!=key}),'cid',self.r)
        for key,value in [('Running',0),('Paused',True),('Restarting',True),('Dead',True),('Pid',False),
                          ('Status','created'),('Error','daemon error'),('OOMKilled',1),('ExitCode',137.0),
                          ('StartedAt',self.state['FinishedAt']),('FinishedAt','0001-01-01T00:00:00Z')]:
            with self.subTest(field=key),self.assertRaises((ValueError,RuntimeError)):
                match(dict(self.info,State=dict(self.state,**{key:value})),'cid',self.r)

    def test_snapshots(self):
        for field in ('attached_exit','state_at_read_loss'):
            self.assertEqual(match(self.info,'cid',dict(self.r,**{field:self.state})),self.state)
            with self.assertRaisesRegex(RuntimeError,'runtime changed'):
                match(self.info,'cid',dict(self.r,**{field:dict(self.state,OOMKilled=True)}))
    def test_binding(self):
        for r in [dict(self.r,image='foreign'),dict(self.r,attach_status=137.0)]:
            with self.assertRaisesRegex(RuntimeError,'exit mismatch'):match(self.info,'cid',r)
        with self.assertRaisesRegex(RuntimeError,'exit mismatch'):match(self.info,'foreign',self.r)
