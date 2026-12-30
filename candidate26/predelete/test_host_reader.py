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

    def test_process(self):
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
        daemon=Mock()
        def run(upstream,blobs):
            self.assertEqual(upstream.resolve_public(),Worker.resolve_public(None))
            for _ in range(4):self.assertEqual(upstream.read_policy(),fixture())
            self.assertFalse(self.left.get_inheritable())
        try:
            with patch('trial.supervise_cold',side_effect=run):
                h.supervise(self.left,daemon,{})
        finally:
            self.left.close()
            _,status=os.waitpid(pid,0)
        self.assertEqual(status,0)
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
        with self.assertRaisesRegex(ValueError,'order'):h.Upstream(self.left,Mock()).read_policy()
