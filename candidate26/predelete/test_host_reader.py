import sys,os,socket,unittest
from pathlib import Path
from unittest.mock import patch,Mock
sys.path.append(str(Path(__file__).resolve().parents[1]))
import host_reader as h
from test_cold_policy import fixture
from test_cold_upstream import Worker

class Reader(unittest.TestCase):
    def setUp(self):
        self.left,self.right=socket.socketpair(type=socket.SOCK_SEQPACKET)
        for s in (self.left,self.right): self.addCleanup(s.close)
        self.ns=patch.object(h,'namespace',side_effect=lambda who:'net:[1]' if who=='1' else 'net:[2]')
        self.ns.start()
        self.addCleanup(self.ns.stop)

    def process(self,action):
        pid=os.fork()
        if not pid:
            self.left.close()
            try:
                with patch.object(h,'namespace',return_value='net:[1]'), \
                     patch.object(h.cold_policy,'read_policy',side_effect=fixture), \
                     patch.object(h.cold_destinations,'resolve_public',return_value=Worker.resolve_public(None)):
                    h.serve(self.right)
            except BaseException:
                os._exit(2)
            os._exit(0)
        self.right.close()
        try:
            action()
        finally:
            self.left.close()
            _,status=os.waitpid(pid,0)
        self.assertEqual(status,0)

    def test_process(self):
        daemon=Mock()
        def run(upstream,blobs):
            self.assertEqual(upstream.resolve_public(),Worker.resolve_public(None))
            for phase in h.ORDER[1:]:self.assertEqual(upstream.read_policy(phase),fixture())
            self.assertFalse(self.left.get_inheritable())
        with patch('trial.supervise_cold',side_effect=run):
            self.process(lambda:h.supervise(self.left,daemon,{}))
        daemon.assert_not_called()

    def test_wrong_namespace(self):
        with patch.object(h,'namespace',return_value='net:[1]'),self.assertRaisesRegex(ValueError,'isolation'):
            h.Upstream(self.left,Mock())

    def test_request_injection(self):
        self.left.send(bytes(33)+b'extra')
        with patch.object(h,'namespace',return_value='net:[1]'),patch.object(h.cold_destinations,'resolve_public') as read:
            with self.assertRaisesRegex(ValueError,'request'):h.serve(self.right)
            read.assert_not_called()

    def test_replay(self):
        self.right.send(bytes(33)+b'{}')
        with self.assertRaisesRegex(ValueError,'binding'):h.Upstream(self.left,Mock()).resolve_public()
        self.assertEqual(self.left.fileno(),-1)

    def test_missing(self):
        with patch('trial.supervise_cold'),self.assertRaisesRegex(ValueError,'incomplete'):
            h.supervise(self.left,Mock(),{})

    def test_out_of_order(self):
        with self.assertRaisesRegex(ValueError,'order'):h.Upstream(self.left,Mock()).read_policy('before')

    def exercise_peer(self,cut):
        import test_cold_upstream as fixture_case
        from cold_policy import finish,replay
        case=fixture_case.Upstream()
        self.addCleanup(case.doCleanups)
        case.setUp()
        worker=case.worker
        volume=case.schedule.volume
        volume.update(case.owners.volume)
        case.owners.volume=volume
        def daemon(*args):
            if args[0]==cut:raise RuntimeError('injected '+cut)
            if args[0]=='rm':
                self.assertEqual(args,('rm','-f',worker.cid))
                worker.started=False
                return worker.cid
            if args[0]=='ps':return ''
            return worker(*args)
        adapter=h.Upstream(self.left,daemon)
        adapter.id=worker.id
        case.worker=adapter
        def run():
            try:
                case.launch()
            finally:
                if len(case.owners.log)==2:case.owners.remove(adapter,worker.cid)
                finish(adapter,worker.id,volume,aborting=bool(cut))
        if cut:
            with self.assertRaisesRegex(RuntimeError,'injected '+cut):run()
            self.assertEqual(adapter.index,-1)
            with self.assertRaisesRegex(ValueError,'aborted upstream'):
                replay(volume['upstream'],worker.id,worker.cid,'net:[1]')
        else:
            run()
            self.assertEqual(adapter.index,5)
            replay(volume['upstream'],worker.id,worker.cid,'net:[1]')
        history=volume['upstream']['policy_observations']
        self.assertEqual(history[-1]['phase'],'after')
        self.assertEqual(history[-1]['bridge']['members'],[])
        if cut=='create':self.assertEqual(volume['pending_peer'],worker.id)
        else:self.assertEqual(case.owners.log[1]['status'],'removed')

    def test_peer_normal(self):self.process(lambda:self.exercise_peer(None))
    def test_peer_create_error(self):self.process(lambda:self.exercise_peer('create'))
    def test_peer_start_error(self):self.process(lambda:self.exercise_peer('start'))
