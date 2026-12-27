import socket,unittest
from unittest.mock import patch
from cold_control import INDEX,MEDIA,restricted_transport


class Cold(unittest.TestCase):
    def test_route(self):
        get=restricted_transport(self.fail)
        with patch('socket.getaddrinfo') as dns:
            for addr in [INDEX+'x',INDEX+'?x',INDEX.replace('pypi.org','localhost')]:
                with self.assertRaisesRegex(ValueError,'control route'),get(addr,MEDIA):
                    self.fail()
            dns.assert_not_called()

    def test_dns(self):
        get=restricted_transport(self.fail)
        for ip in ['127.0.0.1','10.0.0.1','169.254.169.254','224.0.0.1','100.64.0.1']:
            rows=[(socket.AF_INET,socket.SOCK_STREAM,socket.IPPROTO_TCP,'',(s,443))
                  for s in ('8.8.8.8',ip)]
            with patch('socket.getaddrinfo',return_value=rows),patch('socket.socket') as sock:
                with self.assertRaisesRegex(ValueError,'non-public route'),get(INDEX,MEDIA):
                    self.fail()
                sock.assert_not_called()

    def test_transport_timeout(self):
        get=restricted_transport(self.fail)
        with patch('socket.getaddrinfo') as dns:
            for t in (True,0,31,float('nan')):
                with self.assertRaisesRegex(ValueError,'socket timeout'),get(INDEX,MEDIA,timeout=t):
                    self.fail()
            dns.assert_not_called()

    def test_overlay(self):
        from cold_control import handler_overlay
        from rehearsal import prepare
        from pathlib import Path
        from tempfile import TemporaryDirectory
        with TemporaryDirectory() as td:
            root=Path(td)
            prepare(root)
            original=(root/'candidate-src/stage2_framework/layer_b_proxy.py').read_text()
            text=handler_overlay(original)
            self.assertNotIn('urllib.request.build_opener(',text)
            for hook in ('controls.lookup(', 'controls.receive(', 'controls.publish('):
                self.assertEqual(text.count(hook),1)
            with self.assertRaisesRegex(ValueError,'unexpected proxy input'):
                handler_overlay(original+' ')
