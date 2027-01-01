import json,sys,unittest
from pathlib import Path
from unittest.mock import Mock
sys.path.append(str(Path(__file__).resolve().parents[1]))
from cold_seal import observe,absent,Handoff


class Shutdown(unittest.TestCase):
    def setUp(self):
        self.image='sha256:'+'f'*64
        self.ids=['a'*64,'b'*64]
        self.engines=['1'*32,'2'*32]
        self.live=list(self.ids)
        self.commands=[self.make(i) for i in range(2)]
        self.peers=[observe(c,k,self.image) for c,k in zip(self.commands,self.ids)]

    def make(self,i):
        def cmd(*args):
            if args==('info','--format','{{.ID}}'):return self.engines[i]
            if args==('ps','-aq','--no-trunc'):return self.live[i]
            if args==('inspect',self.ids[i]):
                return json.dumps([dict(Id=self.ids[i],Image=self.image,RestartCount=0,
                    State=dict(Status="running",Dead=False,OOMKilled=False,Error="",Running=True,Paused=False,Restarting=False,Pid=50+i,StartedAt='start'))])
            raise AssertionError(args)
        return cmd

    def test_each_peer_must_exit(self):
        pair=Handoff(None,{},*self.commands,self.peers)
        for i in range(2):
            self.live=['','']
            self.live[i]=self.ids[i]
            with self.assertRaisesRegex(ValueError,'proxy residual'):pair.stopped()
        self.live=['','']
        pair.stopped()

    def test_wrong_engine(self):
        self.live=['','']
        pair=Handoff(None,{},*self.commands,self.peers)
        self.engines.reverse()
        with self.assertRaisesRegex(ValueError,'wrong daemon'):pair.stopped()

    def test_switch_mid_check(self):
        with self.assertRaisesRegex(ValueError,'proxy residual'):
            absent(Mock(side_effect=[self.engines[0],'',self.engines[1]]),self.peers[0])

    def test_reused_daemon(self):
        self.peers[1]['daemon']=self.peers[0]['daemon']
        with self.assertRaisesRegex(ValueError,'separate proxies'):Handoff(None,{},*self.commands,self.peers)

    def test_wrong_image(self):
        with self.assertRaisesRegex(ValueError,'proxy identity'):observe(self.commands[0],self.ids[0],'other')

    def test_no_retry_after_failure(self):
        volume={'seal_attempt':1}
        pair=Handoff(None,volume,*self.commands,self.peers)
        with self.assertRaisesRegex(ValueError,'seal already attempted'):
            pair.promote(Mock(volume=volume),None,None,None)
        with self.assertRaisesRegex(ValueError,'unsealed'):pair.check()
        with self.assertRaisesRegex(ValueError,'quarantined handoff'):pair.check()
